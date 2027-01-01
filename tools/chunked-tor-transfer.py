#!/usr/bin/env python3
"""Work-stealing multi-circuit HTTP/HTTPS range downloader over Tor SOCKS5.

Uses a dynamic queue of fixed-size chunks (default 2 MiB) pulled by N concurrent
workers, each with its own RFC 1929 user:pw Tor circuit. Fast circuits steal
remaining chunks while slow-relay stragglers are automatically retried on a
fresh circuit if they stall or exceed a per-chunk deadline.
"""

import argparse
import asyncio
import hashlib
import os
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import time
from urllib.parse import urlparse


def detect_qubes_gateway() -> str:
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


async def socks5_connect(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
    user: str,
    password: str,
    use_tls: bool,
    timeout: float,
):
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(proxy_host, proxy_port), timeout=timeout
    )
    try:
        sock = writer.get_extra_info("socket")
        if sock is not None:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

        writer.write(b"\x05\x01\x02")
        await writer.drain()
        if await asyncio.wait_for(reader.readexactly(2), timeout=timeout) != b"\x05\x02":
            raise RuntimeError("SOCKS5 proxy rejected RFC 1929 auth")

        ub, pb = user.encode("ascii"), password.encode("ascii")
        writer.write(bytes([0x01, len(ub)]) + ub + bytes([len(pb)]) + pb)
        await writer.drain()
        if (await asyncio.wait_for(reader.readexactly(2), timeout=timeout))[1] != 0:
            raise RuntimeError("SOCKS5 auth failed")

        try:
            ipb = socket.inet_aton(target_host)
            req = b"\x05\x01\x00\x01" + ipb + struct.pack("!H", target_port)
        except OSError:
            hb = target_host.encode("ascii")
            req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", target_port)
        writer.write(req)
        await writer.drain()

        hdr = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
        if hdr[1] != 0:
            raise RuntimeError(f"SOCKS5 CONNECT rep={hdr[1]}")
        atyp = hdr[3]
        if atyp == 1:
            await asyncio.wait_for(reader.readexactly(6), timeout=timeout)
        elif atyp == 3:
            ln = (await asyncio.wait_for(reader.readexactly(1), timeout=timeout))[0]
            await asyncio.wait_for(reader.readexactly(ln + 2), timeout=timeout)
        elif atyp == 4:
            await asyncio.wait_for(reader.readexactly(18), timeout=timeout)

        if use_tls:
            ctx = ssl.create_default_context()
            await writer.start_tls(ctx, server_hostname=target_host)
        return reader, writer
    except Exception:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        raise


async def read_http_response(reader: asyncio.StreamReader, timeout: float):
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        ch = await asyncio.wait_for(reader.read(4096), timeout=timeout)
        if not ch:
            raise EOFError("EOF before HTTP headers")
        buf.extend(ch)
    sep = buf.index(b"\r\n\r\n")
    raw_hdrs = buf[:sep].decode("latin1").split("\r\n")
    status_code = int(raw_hdrs[0].split()[1])
    headers = {}
    for line in raw_hdrs[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status_code, headers, bytes(buf[sep + 4 :])


async def fetch_size(args, parsed, extra_hdrs: str) -> int:
    use_tls = parsed.scheme == "https"
    port = parsed.port or (443 if use_tls else 80)
    path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    reader, writer = await socks5_connect(
        args.proxy_host, args.proxy_port, parsed.hostname, port,
        f"head-{secrets.token_hex(4)}", secrets.token_hex(6), use_tls, args.timeout
    )
    try:
        req = f"HEAD {path} HTTP/1.1\r\nHost: {parsed.netloc}\r\n{extra_hdrs}Connection: close\r\n\r\n".encode()
        writer.write(req)
        await writer.drain()
        code, headers, _ = await read_http_response(reader, args.timeout)
        if code != 200 or "content-length" not in headers:
            raise RuntimeError(f"HEAD failed status={code} headers={headers}")
        return int(headers["content-length"])
    finally:
        writer.close()


async def run_transfer(args) -> None:
    parsed = urlparse(args.url)
    use_tls = parsed.scheme == "https"
    port = parsed.port or (443 if use_tls else 80)
    path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    extra_hdrs = "".join(f"{h}\r\n" for h in args.header)

    t_start = time.monotonic()
    total_size = args.size or await fetch_size(args, parsed, extra_hdrs)
    chunk_bytes = args.chunk_mb * 1024 * 1024

    queue: asyncio.Queue[tuple[int, int, int]] = asyncio.Queue()
    idx = 0
    for off in range(0, total_size, chunk_bytes):
        end = min(total_size - 1, off + chunk_bytes - 1)
        queue.put_nowait((idx, off, end))
        idx += 1
    total_chunks = idx

    fd = os.open(args.output, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)
    os.ftruncate(fd, total_size)

    run_id = secrets.token_hex(5)
    completed = 0
    retries = 0
    circuits_rotated = 0

    async def worker(wid: int) -> None:
        nonlocal completed, retries, circuits_rotated
        gen = 0
        reader = writer = None

        async def close_conn():
            nonlocal reader, writer
            if writer is not None:
                try:
                    writer.close()
                except Exception:
                    pass
                reader = writer = None

        try:
            while True:
                try:
                    cidx, start, end = queue.get_nowait()
                except asyncio.QueueEmpty:
                    return
                expected = end - start + 1
                try:
                    if writer is None:
                        user = f"wk{wid}-g{gen}-{run_id}"
                        pw = f"{run_id}-{wid}-{gen}"
                        reader, writer = await socks5_connect(
                            args.proxy_host, args.proxy_port, parsed.hostname, port,
                            user, pw, use_tls, args.connect_timeout
                        )
                    req = (
                        f"GET {path} HTTP/1.1\r\n"
                        f"Host: {parsed.netloc}\r\n"
                        f"Range: bytes={start}-{end}\r\n"
                        f"{extra_hdrs}"
                        f"Connection: keep-alive\r\n\r\n"
                    ).encode()
                    writer.write(req)
                    await writer.drain()

                    c_t0 = time.monotonic()
                    code, headers, first = await read_http_response(reader, args.chunk_timeout)
                    if code not in (200, 206):
                        raise RuntimeError(f"HTTP {code}")
                    data = bytearray(first)
                    while len(data) < expected:
                        rem_time = args.chunk_timeout - (time.monotonic() - c_t0)
                        if rem_time <= 0:
                            raise TimeoutError("chunk stall timeout")
                        ch = await asyncio.wait_for(
                            reader.read(min(262144, expected - len(data))),
                            timeout=min(args.stall_timeout, rem_time),
                        )
                        if not ch:
                            raise EOFError("short body")
                        data.extend(ch)
                    os.pwrite(fd, data[:expected], start)
                    if headers.get("connection", "").lower() == "close":
                        await close_conn()
                    completed += 1
                    queue.task_done()
                except Exception:
                    await close_conn()
                    gen += 1
                    retries += 1
                    circuits_rotated += 1
                    queue.put_nowait((cidx, start, end))
                    queue.task_done()
                    await asyncio.sleep(0.2)
        finally:
            await close_conn()

    workers = [asyncio.create_task(worker(i)) for i in range(min(args.workers, total_chunks))]
    await asyncio.gather(*workers)
    os.close(fd)
    wall = time.monotonic() - t_start

    h = hashlib.sha256()
    with open(args.output, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    sha = h.hexdigest()
    mbs = total_size / (wall * 1024 * 1024)
    mbps = (total_size * 8.0) / (wall * 1e6)
    print(
        f"CHUNKED_OK bytes={total_size} chunks={total_chunks} workers={len(workers)} "
        f"wall={wall:.2f}s rate={mbs:.2f}MiB/s ({mbps:.2f}Mbps) "
        f"retries={retries} rotations={circuits_rotated} sha256={sha}"
    )


def main() -> None:
    ap = argparse.ArgumentParser(description="Work-stealing multi-circuit HTTP range downloader over Tor")
    ap.add_argument("url", help="Target HTTP/HTTPS URL (clearnet or .onion)")
    ap.add_argument("-o", "--output", required=True, help="Output file path")
    ap.add_argument("-w", "--workers", type=int, default=32, help="Concurrent Tor circuits (default: 32)")
    ap.add_argument("--chunk-mb", type=int, default=2, help="Chunk size in MiB (default: 2)")
    ap.add_argument("--proxy", default="", help="Tor SocksPort host:port (default: auto-detect Qubes /qubes-gateway:9150)")
    ap.add_argument("--header", action="append", default=[], help="Extra HTTP header (repeatable)")
    ap.add_argument("--size", type=int, default=0, help="Skip HEAD if size in bytes is known")
    ap.add_argument("--connect-timeout", type=float, default=30.0)
    ap.add_argument("--chunk-timeout", type=float, default=45.0)
    ap.add_argument("--stall-timeout", type=float, default=15.0)
    ap.add_argument("--timeout", type=float, default=30.0)
    args = ap.parse_args()

    if args.proxy:
        args.proxy_host, p_s = args.proxy.rsplit(":", 1)
        args.proxy_port = int(p_s)
    else:
        args.proxy_host = detect_qubes_gateway()
        args.proxy_port = 9150
    asyncio.run(run_transfer(args))


if __name__ == "__main__":
    main()
