#!/usr/bin/env python3
"""High-throughput work-stealing HTTP/HTTPS multi-circuit downloader over Tor SOCKS5.

Designed to overcome Tor's heavy-tailed relay speed distribution without
reducing hop count or degrading guard privacy:
  - Dynamic work-stealing queue of small chunks (default 2 MiB) across N
    isolated RFC 1929 user:pw circuits.
  - Handshake gate (--handshake-gate 4) bounds simultaneous SOCKS5 CONNECT
    dials per upstream port so unmodified stock Tor never triggers the
    O(N_exits * K_pending * N_circuits) CPU freeze (tpo/core/tor#40547).
  - Active slow-circuit eviction (--min-kibs / rolling peer comparison): any
    circuit sustaining far below active peers is closed and replaced with a
    fresh user:pw circuit so the pool converges to fast relays.
  - Speculative tail hedging (--hedge-tail): once the chunk queue empties,
    idle fast circuits race the remaining in-flight chunks in parallel and
    commit whichever finishes first, eliminating slow-relay tail stalls.
  - Multi-proxy round-robin (--proxy host:p1,host:p2,...) for split-guard
    multi-instance Tor (e.g., 2 daemons pinned 1-to-1 to your 2 primary guards).
  - Multi-URL striping (pass multiple URLs for the same file, e.g., across
    multiple v3 Onion Service backends in an Onionbalance-style HS cluster).
  - Strictly validates HTTP 206 Partial Content + Content-Range and publishes
    the final file atomically after optional SHA-256 verification.
"""

import argparse
import asyncio
import hashlib
import os
import re
import secrets
import socket
import ssl
import statistics
import struct
import subprocess
import time
from urllib.parse import urlparse


CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+|\*)$")


class PermanentTransferError(RuntimeError):
    """Non-retryable protocol, HTTP 4xx, or local I/O error."""


class SlowCircuitError(RuntimeError):
    """Circuit speed fell below threshold; evict and replace with a fresh circuit."""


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


def parse_proxies(raw: str) -> list[tuple[str, int]]:
    if not raw:
        return [(detect_qubes_gateway(), 9050)]
    out: list[tuple[str, int]] = []
    last_host = ""
    for item in raw.split(","):
        item = item.strip()
        if not item:
            continue
        if ":" in item:
            h, p_s = item.rsplit(":", 1)
            last_host = h
            out.append((h, int(p_s)))
        elif item.isdigit() and last_host:
            out.append((last_host, int(item)))
        else:
            last_host = item
            out.append((item, 9050))
    return out or [(detect_qubes_gateway(), 9050)]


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


async def fetch_size(args, proxies, parsed, extra_hdrs: str) -> int:
    use_tls = parsed.scheme == "https"
    port = parsed.port or (443 if use_tls else 80)
    path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    last_err: Exception | None = None
    for attempt in range(args.max_retries + 1):
        ph, pp = proxies[attempt % len(proxies)]
        try:
            reader, writer = await socks5_connect(
                ph, pp, parsed.hostname, port,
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

    proxies = parse_proxies(args.proxy)
    dial_sems = [asyncio.Semaphore(max(1, args.handshake_gate)) for _ in proxies]
    targets = []
    for raw_url in args.urls:
        p = urlparse(raw_url)
        if p.scheme not in ("http", "https") or not p.hostname:
            raise SystemExit(f"ERROR: invalid URL: {raw_url}")
        targets.append(p)
    extra_hdrs = "".join(f"{h}\r\n" for h in args.header)

    t_start = time.monotonic()
    total_size = args.size or await fetch_size(args, proxies, targets[0], extra_hdrs)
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
        print(f"CHUNKED_OK bytes=0 chunks=0 workers=0 wall=0.00s rate=0.00MiB/s (0.00Mbps) retries=0 evictions=0 hedges=0 sha256={sha}")
        return

    chunk_bytes = args.chunk_mb * 1024 * 1024
    chunks: list[tuple[int, int]] = []
    for off in range(0, total_size, chunk_bytes):
        chunks.append((off, min(total_size - 1, off + chunk_bytes - 1)))
    total_chunks = len(chunks)

    # Shared work state supporting dynamic stealing + speculative tail hedging
    pending: list[int] = list(range(total_chunks))
    attempts: list[int] = [0] * total_chunks
    done_mask: list[bool] = [False] * total_chunks
    in_flight: dict[int, int] = {}  # chunk_idx -> number of active racers
    done_count = 0

    run_id = secrets.token_hex(5)
    retries = 0
    evictions = 0
    hedges = 0
    fatal_error: Exception | None = None
    abort = asyncio.Event()
    worker_rates: dict[int, float] = {}  # wid -> last chunk KiB/s

    def pick_next_chunk() -> tuple[int, bool] | None:
        nonlocal hedges
        if pending:
            cidx = pending.pop(0)
            in_flight[cidx] = in_flight.get(cidx, 0) + 1
            return cidx, False
        if args.hedge_tail and done_count < total_chunks:
            # Pick an unfinished in-flight chunk with fewest racers (max 2 racers per chunk)
            candidates = [
                (cnt, cidx)
                for cidx, cnt in in_flight.items()
                if not done_mask[cidx] and cnt < 2
            ]
            if candidates:
                candidates.sort()
                cidx = candidates[0][1]
                in_flight[cidx] += 1
                hedges += 1
                return cidx, True
        return None

    fd = os.open(tmp_output, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)
    try:
        os.ftruncate(fd, total_size)

        async def worker(wid: int) -> None:
            nonlocal done_count, retries, evictions, fatal_error
            p_idx = wid % len(proxies)
            t_idx = wid % len(targets)
            ph, pp = proxies[p_idx]
            parsed = targets[t_idx]
            use_tls = parsed.scheme == "https"
            port = parsed.port or (443 if use_tls else 80)
            path = parsed.path + (f"?{parsed.query}" if parsed.query else "")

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
                while not abort.is_set() and done_count < total_chunks:
                    pick = pick_next_chunk()
                    if pick is None:
                        await asyncio.sleep(0.05)
                        continue
                    cidx, is_hedge = pick
                    start, end = chunks[cidx]
                    expected = end - start + 1
                    committed = False
                    try:
                        if writer is None:
                            user = f"wk{wid}-g{gen}-{run_id}"
                            pw = f"{run_id}-{wid}-{gen}"
                            async with dial_sems[p_idx]:
                                if abort.is_set() or done_mask[cidx]:
                                    continue
                                reader, writer = await socks5_connect(
                                    ph, pp, parsed.hostname, port,
                                    user, pw, use_tls, args.connect_timeout
                                )

                        if done_mask[cidx]:
                            continue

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

                        if len(first) > expected:
                            raise PermanentTransferError(f"extra body bytes ({len(first)} > {expected})")
                        data = bytearray(first)
                        b_t0 = time.monotonic()
                        while len(data) < expected:
                            if done_mask[cidx]:
                                # Another hedged racer already completed this chunk; drop cleanly
                                await close_conn()
                                break
                            elapsed = time.monotonic() - b_t0
                            if elapsed >= args.evict_grace and len(data) < expected:
                                cur_kibs = (len(data) / 1024.0) / elapsed
                                floor_kibs = args.min_kibs
                                if len(worker_rates) >= 4:
                                    med = statistics.median(worker_rates.values())
                                    floor_kibs = max(floor_kibs, med * args.evict_ratio)
                                if cur_kibs < floor_kibs:
                                    raise SlowCircuitError(
                                        f"slow circuit {cur_kibs:.0f}KiB/s < floor {floor_kibs:.0f}KiB/s"
                                    )
                            rem_time = args.chunk_timeout - (time.monotonic() - c_t0)
                            if rem_time <= 0:
                                raise TimeoutError("chunk deadline exceeded")
                            ch = await asyncio.wait_for(
                                reader.read(min(262144, expected - len(data))),
                                timeout=min(args.stall_timeout, rem_time),
                            )
                            if not ch:
                                raise EOFError(f"short body {len(data)}/{expected}")
                            data.extend(ch)

                        if len(data) == expected and not done_mask[cidx]:
                            try:
                                pwrite_all(fd, data, start)
                            except OSError as io_err:
                                raise PermanentTransferError(f"local write error: {io_err}") from io_err
                            done_mask[cidx] = True
                            done_count += 1
                            committed = True
                            dt_c = max(0.01, time.monotonic() - c_t0)
                            worker_rates[wid] = (expected / 1024.0) / dt_c

                        if headers.get("connection", "").lower() == "close":
                            await close_conn()
                    except PermanentTransferError as pe:
                        await close_conn()
                        fatal_error = pe
                        abort.set()
                        return
                    except SlowCircuitError:
                        await close_conn()
                        gen += 1
                        evictions += 1
                        worker_rates.pop(wid, None)
                    except Exception as e:
                        await close_conn()
                        gen += 1
                        retries += 1
                        worker_rates.pop(wid, None)
                        if not done_mask[cidx] and not is_hedge:
                            attempts[cidx] += 1
                            if attempts[cidx] > args.max_retries:
                                fatal_error = RuntimeError(
                                    f"chunk {cidx} ({start}-{end}) failed after {attempts[cidx]} attempts: {e}"
                                )
                                abort.set()
                                return
                    finally:
                        rem = in_flight.get(cidx, 1) - 1
                        if rem <= 0:
                            in_flight.pop(cidx, None)
                        else:
                            in_flight[cidx] = rem
                        if not committed and not done_mask[cidx] and rem <= 0 and not abort.is_set():
                            # Re-queue at front so fast circuits pick it up immediately
                            pending.insert(0, cidx)
            finally:
                await close_conn()

        n_workers = min(args.workers, max(total_chunks, 1))
        workers = [asyncio.create_task(worker(i)) for i in range(n_workers)]
        await asyncio.gather(*workers)

        if fatal_error is not None:
            raise fatal_error
        if done_count != total_chunks:
            raise RuntimeError(f"unfinished chunks: {done_count}/{total_chunks}")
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
        f"retries={retries} evictions={evictions} hedges={hedges} sha256={sha}"
    )


def main() -> None:
    ap = argparse.ArgumentParser(description="Work-stealing hedged multi-circuit HTTP range downloader over Tor")
    ap.add_argument("urls", nargs="+", help="One or more HTTP/HTTPS URLs for the same file (e.g. multiple .onion HS mirrors)")
    ap.add_argument("-o", "--output", required=True, help="Output file path")
    ap.add_argument("-w", "--workers", type=int, default=24, help="Concurrent Tor circuits (default: 24)")
    ap.add_argument("--chunk-mb", type=int, default=2, help="Chunk size in MiB (default: 2)")
    ap.add_argument("--proxy", default="", help="Tor SocksPort(s) comma-separated (default: auto-detect Qubes /qubes-gateway:9050)")
    ap.add_argument("--header", action="append", default=[], help="Extra HTTP header (repeatable)")
    ap.add_argument("--size", type=int, default=0, help="Skip HEAD if size in bytes is known")
    ap.add_argument("--expected-sha256", default="", help="Verify final file SHA-256 before publishing output")
    ap.add_argument("--max-retries", type=int, default=6, help="Max retries per chunk on transient errors (default: 6)")
    ap.add_argument("--handshake-gate", type=int, default=4, help="Max simultaneous SOCKS5 dials per proxy port (default: 4)")
    ap.add_argument("--min-kibs", type=float, default=150.0, help="Evict circuits slower than this KiB/s after grace (default: 150)")
    ap.add_argument("--evict-ratio", type=float, default=0.20, help="Also evict circuits slower than this fraction of median peer speed (default: 0.20)")
    ap.add_argument("--evict-grace", type=float, default=3.5, help="Seconds before slow-circuit eviction triggers (default: 3.5)")
    ap.add_argument("--no-hedge-tail", dest="hedge_tail", action="store_false", default=True, help="Disable speculative tail-chunk racing")
    ap.add_argument("--connect-timeout", type=float, default=25.0)
    ap.add_argument("--chunk-timeout", type=float, default=35.0)
    ap.add_argument("--stall-timeout", type=float, default=12.0)
    ap.add_argument("--timeout", type=float, default=25.0)
    args = ap.parse_args()
    asyncio.run(run_transfer(args))


if __name__ == "__main__":
    main()
