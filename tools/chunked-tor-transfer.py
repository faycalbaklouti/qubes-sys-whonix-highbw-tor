#!/usr/bin/env python3
"""Work-stealing multi-circuit HTTP/HTTPS range downloader over Tor SOCKS5.

Uses a dynamic queue of fixed-size chunks (default 2 MiB) pulled by N concurrent
workers, each with its own RFC 1929 user:pw Tor circuit. Fast circuits steal
remaining chunks while slow-relay stragglers are retried on fresh circuits up to
a bounded retry limit. Strictly requires HTTP 206 Partial Content with a matching
Content-Range header and publishes the output file atomically after verification.
"""

import argparse
import asyncio
import hashlib
import os
import re
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import time
from urllib.parse import urlparse


CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+|\*)$")


class PermanentTransferError(RuntimeError):
    """Non-retryable protocol, HTTP 4xx, or local I/O error."""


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


def pwrite_all(fd: int, data: bytes | bytearray | memoryview, offset: int) -> None:
    mv = memoryview(data)
    written = 0
    total = len(mv)
    while written < total:
        n = os.pwrite(fd, mv[written:], offset + written)
        if n <= 0:
            raise PermanentTransferError(f"short pwrite at offset {offset + written}")
        written += n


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
        else:
            raise RuntimeError(f"unexpected SOCKS5 reply ATYP {atyp}")

        if use_tls:
            ctx = ssl.create_default_context()
            await writer.start_tls(ctx, server_hostname=target_host)
        return reader, writer
    except Exception:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
        except Exception:
            pass
        raise


async def read_http_response(reader: asyncio.StreamReader, timeout: float):
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        if len(buf) > 65536:
            raise PermanentTransferError("HTTP response header exceeded 64 KiB")
        ch = await asyncio.wait_for(reader.read(4096), timeout=timeout)
        if not ch:
            raise EOFError("EOF before HTTP headers")
        buf.extend(ch)
    sep = buf.index(b"\r\n\r\n")
    raw_hdrs = buf[:sep].decode("latin1").split("\r\n")
    parts = raw_hdrs[0].split()
    if len(parts) < 2 or not parts[1].isdigit():
        raise PermanentTransferError(f"malformed HTTP status line: {raw_hdrs[0]!r}")
    status_code = int(parts[1])
    headers: dict[str, str] = {}
    for line in raw_hdrs[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status_code, headers, bytes(buf[sep + 4 :])


async def read_exact_body(
    reader: asyncio.StreamReader,
    first: bytes,
    expected: int,
    t0: float,
    chunk_timeout: float,
    stall_timeout: float,
) -> bytes:
    if len(first) > expected:
        raise PermanentTransferError(f"server sent extra body bytes ({len(first)} > {expected})")
    data = bytearray(first)
    while len(data) < expected:
        rem_time = chunk_timeout - (time.monotonic() - t0)
        if rem_time <= 0:
            raise TimeoutError("chunk deadline exceeded")
        ch = await asyncio.wait_for(
            reader.read(min(262144, expected - len(data))),
            timeout=min(stall_timeout, rem_time),
        )
        if not ch:
            raise EOFError(f"short body {len(data)}/{expected}")
        data.extend(ch)
    return bytes(data)


async def fetch_size(args, parsed, extra_hdrs: str) -> int:
    use_tls = parsed.scheme == "https"
    port = parsed.port or (443 if use_tls else 80)
    path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    last_err: Exception | None = None
    for attempt in range(args.max_retries + 1):
        try:
            reader, writer = await socks5_connect(
                args.proxy_host, args.proxy_port, parsed.hostname, port,
                f"head-{attempt}-{secrets.token_hex(4)}", secrets.token_hex(6), use_tls, args.timeout
            )
            try:
                req = f"HEAD {path} HTTP/1.1\r\nHost: {parsed.netloc}\r\n{extra_hdrs}Connection: close\r\n\r\n".encode()
                writer.write(req)
                await writer.drain()
                code, headers, _ = await read_http_response(reader, args.timeout)
                if code in (400, 401, 403, 404, 405, 410):
                    raise PermanentTransferError(f"HEAD failed permanently with HTTP {code}")
                if code != 200 or "content-length" not in headers:
                    raise RuntimeError(f"HEAD failed status={code}")
                return int(headers["content-length"])
            finally:
                writer.close()
                try:
                    await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
                except Exception:
                    pass
        except PermanentTransferError:
            raise
        except Exception as e:
            last_err = e
    raise RuntimeError(f"HEAD failed after retries: {last_err}")


async def run_transfer(args) -> None:
    if args.workers < 1:
        raise SystemExit("ERROR: --workers must be >= 1")
    if args.chunk_mb < 1:
        raise SystemExit("ERROR: --chunk-mb must be >= 1")

    parsed = urlparse(args.url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise SystemExit(f"ERROR: invalid URL: {args.url}")
    use_tls = parsed.scheme == "https"
    port = parsed.port or (443 if use_tls else 80)
    path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    extra_hdrs = "".join(f"{h}\r\n" for h in args.header)

    t_start = time.monotonic()
    total_size = args.size or await fetch_size(args, parsed, extra_hdrs)
    if total_size < 0:
        raise SystemExit("ERROR: negative content length")

    tmp_output = f"{args.output}.part.{os.getpid()}"
    if total_size == 0:
        with open(tmp_output, "wb"):
            pass
        os.replace(tmp_output, args.output)
        sha = hashlib.sha256(b"").hexdigest()
        if args.expected_sha256 and sha != args.expected_sha256.lower():
            raise SystemExit(f"ERROR: sha256 mismatch got={sha} want={args.expected_sha256}")
        print(f"CHUNKED_OK bytes=0 chunks=0 workers=0 wall=0.00s rate=0.00MiB/s (0.00Mbps) retries=0 rotations=0 sha256={sha}")
        return

    chunk_bytes = args.chunk_mb * 1024 * 1024
    queue: asyncio.Queue[tuple[int, int, int, int]] = asyncio.Queue()
    idx = 0
    for off in range(0, total_size, chunk_bytes):
        end = min(total_size - 1, off + chunk_bytes - 1)
        queue.put_nowait((idx, off, end, 0))
        idx += 1
    total_chunks = idx

    run_id = secrets.token_hex(5)
    retries = 0
    circuits_rotated = 0
    fatal_error: Exception | None = None
    abort = asyncio.Event()
    dial_sem = asyncio.Semaphore(max(1, args.handshake_gate))

    fd = os.open(tmp_output, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)
    try:
        os.ftruncate(fd, total_size)

        async def worker(wid: int) -> None:
            nonlocal retries, circuits_rotated, fatal_error
            gen = 0
            reader = writer = None

            async def close_conn():
                nonlocal reader, writer
                if writer is not None:
                    try:
                        writer.close()
                        await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
                    except Exception:
                        pass
                    reader = writer = None

            try:
                while not abort.is_set():
                    try:
                        cidx, start, end, attempt = queue.get_nowait()
                    except asyncio.QueueEmpty:
                        return
                    expected = end - start + 1
                    try:
                        if writer is None:
                            user = f"wk{wid}-g{gen}-{run_id}"
                            pw = f"{run_id}-{wid}-{gen}"
                            async with dial_sem:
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

                        if code in (400, 401, 403, 404, 405, 410, 416):
                            raise PermanentTransferError(f"HTTP {code} on chunk {cidx} ({start}-{end})")
                        if "transfer-encoding" in headers and "chunked" in headers["transfer-encoding"].lower():
                            raise PermanentTransferError("chunked Transfer-Encoding not supported for range bodies")

                        if code == 206:
                            cr = headers.get("content-range", "")
                            m = CONTENT_RANGE_RE.match(cr)
                            if not m:
                                raise PermanentTransferError(f"invalid Content-Range {cr!r}")
                            r_start, r_end, r_total = int(m.group(1)), int(m.group(2)), m.group(3)
                            if r_start != start or r_end != end:
                                raise PermanentTransferError(
                                    f"Content-Range mismatch: got {r_start}-{r_end}, expected {start}-{end}"
                                )
                            if r_total != "*" and int(r_total) != total_size:
                                raise PermanentTransferError(
                                    f"Content-Range total mismatch: got {r_total}, expected {total_size}"
                                )
                        elif code == 200 and total_chunks == 1 and start == 0 and end == total_size - 1:
                            pass
                        elif code == 200:
                            raise PermanentTransferError(
                                "server ignored Range header and returned HTTP 200 for partial request"
                            )
                        else:
                            raise RuntimeError(f"HTTP {code}")

                        cl = headers.get("content-length")
                        if cl is not None and int(cl) != expected:
                            raise PermanentTransferError(f"Content-Length {cl} != expected {expected}")

                        data = await read_exact_body(
                            reader, first, expected, c_t0, args.chunk_timeout, args.stall_timeout
                        )
                        try:
                            pwrite_all(fd, data, start)
                        except OSError as io_err:
                            raise PermanentTransferError(f"local write error: {io_err}") from io_err

                        if headers.get("connection", "").lower() == "close":
                            await close_conn()
                        queue.task_done()
                    except PermanentTransferError as pe:
                        await close_conn()
                        fatal_error = pe
                        abort.set()
                        queue.task_done()
                        return
                    except Exception as e:
                        await close_conn()
                        gen += 1
                        retries += 1
                        circuits_rotated += 1
                        if attempt >= args.max_retries:
                            fatal_error = RuntimeError(
                                f"chunk {cidx} ({start}-{end}) failed after {attempt + 1} attempts: {e}"
                            )
                            abort.set()
                            queue.task_done()
                            return
                        queue.put_nowait((cidx, start, end, attempt + 1))
                        queue.task_done()
                        await asyncio.sleep(0.2)
            finally:
                await close_conn()

        n_workers = min(args.workers, total_chunks)
        workers = [asyncio.create_task(worker(i)) for i in range(n_workers)]
        await asyncio.gather(*workers)

        if fatal_error is not None:
            raise fatal_error
        if not queue.empty():
            raise RuntimeError("transfer ended with unfinished chunks in queue")
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(tmp_output)
        except OSError:
            pass
        raise
    else:
        os.fsync(fd)
        os.close(fd)

    wall = time.monotonic() - t_start
    h = hashlib.sha256()
    with open(tmp_output, "rb") as f:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            h.update(b)
    sha = h.hexdigest()
    if args.expected_sha256 and sha != args.expected_sha256.lower():
        try:
            os.unlink(tmp_output)
        except OSError:
            pass
        raise SystemExit(f"ERROR: sha256 mismatch got={sha} want={args.expected_sha256}")

    os.replace(tmp_output, args.output)
    mbs = total_size / (wall * 1024 * 1024)
    mbps = (total_size * 8.0) / (wall * 1e6)
    print(
        f"CHUNKED_OK bytes={total_size} chunks={total_chunks} workers={n_workers} "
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
    ap.add_argument("--expected-sha256", default="", help="Verify final file SHA-256 before publishing output")
    ap.add_argument("--max-retries", type=int, default=5, help="Max retries per chunk on transient errors (default: 5)")
    ap.add_argument("--handshake-gate", type=int, default=4, help="Max concurrent SOCKS5 CONNECT dials in flight (default: 4; prevents Tor #40547 CPU freeze)")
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
