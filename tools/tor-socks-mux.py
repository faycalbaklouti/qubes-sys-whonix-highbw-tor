#!/usr/bin/env python3
"""Zero-dependency local SOCKS5 stream-isolating proxy for Qubes OS + sys-whonix.

Accepts local SOCKS5 connections from unmodified clients (rclone, curl, aria2c,
lftp, etc.) and forwards each connection upstream to sys-whonix Tor with unique
RFC 1929 username/password credentials so Tor's IsolateSOCKSAuth places each
concurrent stream (or each pool slot) on an independent Tor circuit.

Modes:
  per-conn  Every incoming TCP connection receives a fresh unique user:pw.
  pool      Round-robin across N sticky user:pw slots (with a per-run random
            password nonce). Ideal with sys-whonix port 9150
            (KeepAliveIsolateSOCKSAuth) for multi-file or chunked transfers so
            N circuits are built once and reused in parallel without spamming
            Tor relays with unnecessary circuit builds.
"""

import argparse
import asyncio
import os
import resource
import secrets
import signal
import socket
import struct
import subprocess
import sys
import time


def detect_qubes_gateway() -> str:
    """Return Qubes NetVM gateway IP (sys-whonix) if running in a Qubes AppVM."""
    try:
        out = subprocess.check_output(
            ["qubesdb-read", "/qubes-gateway"],
            stderr=subprocess.DEVNULL,
            timeout=3,
        ).decode().strip()
        if out:
            return out
    except (OSError, subprocess.SubprocessError):
        pass
    return "127.0.0.1"


def raise_nofile(target: int = 65536) -> None:
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        new_soft = min(target, hard) if hard != resource.RLIM_INFINITY else target
        if new_soft > soft:
            resource.setrlimit(resource.RLIMIT_NOFILE, (new_soft, hard))
    except OSError:
        pass


class CredAllocator:
    def __init__(self, mode: str, pool_size: int, prefix: str) -> None:
        self.mode = mode
        self.pool_size = max(1, pool_size)
        self.prefix = prefix
        self.run_nonce = secrets.token_hex(6)
        self._seq = 0

    def next_creds(self) -> tuple[str, str]:
        idx = self._seq
        self._seq += 1
        if self.mode == "pool":
            slot = idx % self.pool_size
            return f"{self.prefix}-s{slot}", f"{self.run_nonce}-{slot}"
        return f"{self.prefix}-c{idx}", secrets.token_hex(8)


async def read_socks5_request(reader: asyncio.StreamReader, timeout: float) -> tuple[int, bytes, int]:
    """Perform downstream SOCKS5 handshake and return (atyp, raw_addr_field, port)."""
    hdr = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
    if hdr[0] != 0x05:
        raise ValueError(f"unsupported SOCKS version {hdr[0]}")
    nmethods = hdr[1]
    methods = await asyncio.wait_for(reader.readexactly(nmethods), timeout=timeout)
    return methods


async def relay_one_direction(
    src: asyncio.StreamReader,
    dst: asyncio.StreamWriter,
    buf_size: int,
    stats: list[int],
    idx: int,
) -> None:
    try:
        while True:
            data = await src.read(buf_size)
            if not data:
                break
            dst.write(data)
            await dst.drain()
            stats[idx] += len(data)
    except (OSError, asyncio.CancelledError):
        pass
    finally:
        try:
            if dst.can_write_eof():
                dst.write_eof()
        except OSError:
            pass


class SocksMuxServer:
    def __init__(
        self,
        upstream_host: str,
        upstream_port: int,
        creds: CredAllocator,
        buf_size: int,
        connect_timeout: float,
    ) -> None:
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.creds = creds
        self.buf_size = buf_size
        self.connect_timeout = connect_timeout
        self.active = 0
        self.total = 0
        self.failed = 0
        self.bytes_io = [0, 0]  # [client->upstream, upstream->client]

    @staticmethod
    def _tune_socket(writer: asyncio.StreamWriter) -> None:
        sock = writer.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass

    async def handle_client(
        self, c_reader: asyncio.StreamReader, c_writer: asyncio.StreamWriter
    ) -> None:
        self.active += 1
        self.total += 1
        self._tune_socket(c_writer)
        u_writer = None
        try:
            # 1. Downstream SOCKS5 greeting
            hdr = await asyncio.wait_for(c_reader.readexactly(2), timeout=15.0)
            if hdr[0] != 0x05:
                return
            methods = await asyncio.wait_for(c_reader.readexactly(hdr[1]), timeout=15.0)
            if 0x00 in methods:
                c_writer.write(b"\x05\x00")
                await c_writer.drain()
            elif 0x02 in methods:
                c_writer.write(b"\x05\x02")
                await c_writer.drain()
                ver_ulen = await asyncio.wait_for(c_reader.readexactly(2), timeout=15.0)
                await asyncio.wait_for(c_reader.readexactly(ver_ulen[1]), timeout=15.0)
                plen = (await asyncio.wait_for(c_reader.readexactly(1), timeout=15.0))[0]
                await asyncio.wait_for(c_reader.readexactly(plen), timeout=15.0)
                c_writer.write(b"\x01\x00")
                await c_writer.drain()
            else:
                c_writer.write(b"\x05\xff")
                await c_writer.drain()
                return

            # 2. Downstream CONNECT request
            req_hdr = await asyncio.wait_for(c_reader.readexactly(4), timeout=15.0)
            ver, cmd, _rsv, atyp = req_hdr
            if ver != 0x05 or cmd != 0x01:
                c_writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                await c_writer.drain()
                return
            if atyp == 0x01:
                addr_raw = await asyncio.wait_for(c_reader.readexactly(4), timeout=15.0)
            elif atyp == 0x03:
                alen = await asyncio.wait_for(c_reader.readexactly(1), timeout=15.0)
                host_bytes = await asyncio.wait_for(c_reader.readexactly(alen[0]), timeout=15.0)
                addr_raw = alen + host_bytes
            elif atyp == 0x04:
                addr_raw = await asyncio.wait_for(c_reader.readexactly(16), timeout=15.0)
            else:
                c_writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                await c_writer.drain()
                return
            port_raw = await asyncio.wait_for(c_reader.readexactly(2), timeout=15.0)

            # 3. Upstream connection to sys-whonix Tor with isolated RFC 1929 auth
            user, pw = self.creds.next_creds()
            u_reader, u_writer = await asyncio.wait_for(
                asyncio.open_connection(self.upstream_host, self.upstream_port),
                timeout=self.connect_timeout,
            )
            self._tune_socket(u_writer)

            u_writer.write(b"\x05\x01\x02")
            await u_writer.drain()
            u_meth = await asyncio.wait_for(u_reader.readexactly(2), timeout=self.connect_timeout)
            if u_meth != b"\x05\x02":
                raise RuntimeError(f"upstream rejected RFC1929 auth: {u_meth!r}")

            ub, pb = user.encode("ascii"), pw.encode("ascii")
            u_writer.write(bytes([0x01, len(ub)]) + ub + bytes([len(pb)]) + pb)
            await u_writer.drain()
            u_auth = await asyncio.wait_for(u_reader.readexactly(2), timeout=self.connect_timeout)
            if u_auth[1] != 0x00:
                raise RuntimeError(f"upstream auth failed: {u_auth!r}")

            # Forward exact CONNECT request (preserving ATYP=3 domain / .onion)
            u_writer.write(req_hdr + addr_raw + port_raw)
            await u_writer.drain()

            u_rep = await asyncio.wait_for(u_reader.readexactly(4), timeout=self.connect_timeout)
            rep_atyp = u_rep[3]
            if rep_atyp == 0x01:
                rep_tail = await asyncio.wait_for(u_reader.readexactly(6), timeout=self.connect_timeout)
            elif rep_atyp == 0x03:
                rlen = await asyncio.wait_for(u_reader.readexactly(1), timeout=self.connect_timeout)
                rep_tail = rlen + await asyncio.wait_for(u_reader.readexactly(rlen[0] + 2), timeout=self.connect_timeout)
            elif rep_atyp == 0x04:
                rep_tail = await asyncio.wait_for(u_reader.readexactly(18), timeout=self.connect_timeout)
            else:
                raise RuntimeError(f"invalid upstream reply atyp={rep_atyp}")

            c_writer.write(u_rep + rep_tail)
            await c_writer.drain()
            if u_rep[1] != 0x00:
                self.failed += 1
                return

            # 4. Bidirectional relay
            t1 = asyncio.create_task(relay_one_direction(c_reader, u_writer, self.buf_size, self.bytes_io, 0))
            t2 = asyncio.create_task(relay_one_direction(u_reader, c_writer, self.buf_size, self.bytes_io, 1))
            await asyncio.gather(t1, t2)
        except Exception:
            self.failed += 1
            try:
                c_writer.write(b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00")
                await c_writer.drain()
            except OSError:
                pass
        finally:
            self.active -= 1
            for w in (u_writer, c_writer):
                if w is not None:
                    try:
                        w.close()
                    except OSError:
                        pass


async def run_server(args: argparse.Namespace) -> None:
    raise_nofile(65536)
    l_host, l_port_s = args.listen.rsplit(":", 1)
    l_port = int(l_port_s)
    if args.upstream:
        if ":" in args.upstream:
            u_host, u_port_s = args.upstream.rsplit(":", 1)
            u_port = int(u_port_s)
        else:
            u_host, u_port = args.upstream, 9150 if args.mode == "pool" else 9050
    else:
        u_host = detect_qubes_gateway()
        u_port = 9150 if args.mode == "pool" else 9050

    creds = CredAllocator(args.mode, args.pool_size, args.prefix)
    mux = SocksMuxServer(u_host, u_port, creds, args.buffer_kb * 1024, args.connect_timeout)
    server = await asyncio.start_server(mux.handle_client, l_host, l_port, backlog=4096)
    print(
        f"tor-socks-mux listening on {l_host}:{l_port} -> {u_host}:{u_port} "
        f"(mode={args.mode}, pool_size={args.pool_size}, buf={args.buffer_kb}KiB)",
        flush=True,
    )

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass

    async def stats_loop() -> None:
        while not stop.is_set():
            try:
                await asyncio.wait_for(stop.wait(), timeout=args.stats_interval)
            except asyncio.TimeoutError:
                tx_mb = mux.bytes_io[0] / (1024 * 1024)
                rx_mb = mux.bytes_io[1] / (1024 * 1024)
                print(
                    f"[stats] active={mux.active} total={mux.total} failed={mux.failed} "
                    f"tx={tx_mb:.2f}MiB rx={rx_mb:.2f}MiB",
                    flush=True,
                )

    stats_task = asyncio.create_task(stats_loop()) if args.stats_interval > 0 else None
    async with server:
        await stop.wait()
    if stats_task:
        stats_task.cancel()


def main() -> None:
    ap = argparse.ArgumentParser(description="Local SOCKS5 stream-isolating proxy for Tor/sys-whonix")
    ap.add_argument("--listen", default="127.0.0.1:9155", help="Local listen host:port (default: 127.0.0.1:9155)")
    ap.add_argument("--upstream", default="", help="Upstream Tor SocksPort host:port (default: auto-detect Qubes /qubes-gateway)")
    ap.add_argument("--mode", choices=["per-conn", "pool"], default="per-conn", help="Isolation mode (default: per-conn)")
    ap.add_argument("--pool-size", type=int, default=32, help="Number of circuits in pool mode (default: 32)")
    ap.add_argument("--prefix", default="hbw", help="SOCKS5 username prefix (default: hbw)")
    ap.add_argument("--buffer-kb", type=int, default=256, help="Copy buffer size in KiB (default: 256)")
    ap.add_argument("--connect-timeout", type=float, default=60.0, help="Upstream connect/circuit timeout in seconds")
    ap.add_argument("--stats-interval", type=float, default=0.0, help="Print stats every N seconds (0 = off)")
    args = ap.parse_args()
    asyncio.run(run_server(args))


if __name__ == "__main__":
    main()
