#!/usr/bin/env python3
"""Zero-dependency SOCKS5 ProxyCommand / RSYNC_CONNECT_PROG helper with RFC 1929 user:pw isolation.

Usage:
  SSH:
    ssh.anondist-orig -o ProxyCommand="python3 socks5-proxycmd.py %h %p" user@host
  rsync daemon over Tor v3 Onion Service:
    RSYNC_CONNECT_PROG="python3 socks5-proxycmd.py --user w1 --password run1 %H 873" rsync ...
"""

import argparse
import errno
import os
import secrets
import selectors
import socket
import struct
import subprocess
import sys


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


def read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF from SOCKS5 proxy")
        buf.extend(chunk)
    return bytes(buf)


def socks5_dial(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
    user: str,
    password: str,
    timeout: float,
) -> socket.socket:
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

        # RFC 1929 username/password auth method (0x02)
        sock.sendall(b"\x05\x01\x02")
        if read_exact(sock, 2) != b"\x05\x02":
            raise RuntimeError("SOCKS5 proxy rejected username/password auth")

        ub, pb = user.encode("ascii"), password.encode("ascii")
        if not (1 <= len(ub) <= 255) or not (1 <= len(pb) <= 255):
            raise ValueError("SOCKS5 username and password must be 1..255 ASCII bytes")
        sock.sendall(bytes([0x01, len(ub)]) + ub + bytes([len(pb)]) + pb)
        if read_exact(sock, 2)[1] != 0x00:
            raise RuntimeError("SOCKS5 authentication failed")

        # Always resolve hostnames (.onion or DNS) remotely through Tor (ATYP=3)
        try:
            ipb = socket.inet_aton(target_host)
            req = b"\x05\x01\x00\x01" + ipb + struct.pack("!H", target_port)
        except OSError:
            try:
                ip6b = socket.inet_pton(socket.AF_INET6, target_host)
                req = b"\x05\x01\x00\x04" + ip6b + struct.pack("!H", target_port)
            except OSError:
                hb = target_host.encode("ascii")
                req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", target_port)

        sock.sendall(req)
        hdr = read_exact(sock, 4)
        if hdr[1] != 0x00:
            raise RuntimeError(f"SOCKS5 CONNECT failed with reply code {hdr[1]}")
        atyp = hdr[3]
        if atyp == 0x01:
            read_exact(sock, 6)
        elif atyp == 0x03:
            ln = read_exact(sock, 1)[0]
            read_exact(sock, ln + 2)
        elif atyp == 0x04:
            read_exact(sock, 18)
        else:
            raise RuntimeError(f"unexpected SOCKS5 reply ATYP {atyp}")

        sock.settimeout(None)
        return sock
    except Exception:
        sock.close()
        raise


def relay_stdio(sock: socket.socket, buf_size: int = 131072) -> None:
    """Full-duplex relay tracking both half-close directions independently."""
    stdin_fd = sys.stdin.fileno()
    stdout_fd = sys.stdout.fileno()
    sock_fd = sock.fileno()

    os.set_blocking(stdin_fd, False)
    os.set_blocking(stdout_fd, False)
    sock.setblocking(False)

    sel = selectors.DefaultSelector()
    try:
        to_sock = bytearray()
        to_stdout = bytearray()
        stdin_eof = False
        sock_read_eof = False
        sock_write_closed = False
        stdout_closed = False

        def set_reg(fd: int, events: int, tag: str) -> None:
            try:
                key = sel.get_key(fd)
                if events:
                    if key.events != events:
                        sel.modify(fd, events, tag)
                else:
                    sel.unregister(fd)
            except KeyError:
                if events:
                    sel.register(fd, events, tag)

        while not (
            (sock_read_eof and (not to_stdout or stdout_closed))
            and (sock_write_closed or (stdin_eof and not to_sock))
        ):
            in_ev = (
                selectors.EVENT_READ
                if (not stdin_eof and not sock_write_closed and len(to_sock) < buf_size * 4)
                else 0
            )
            out_ev = selectors.EVENT_WRITE if (to_stdout and not stdout_closed) else 0
            sock_ev = 0
            if not sock_read_eof and not stdout_closed and len(to_stdout) < buf_size * 4:
                sock_ev |= selectors.EVENT_READ
            if to_sock and not sock_write_closed:
                sock_ev |= selectors.EVENT_WRITE

            set_reg(stdin_fd, in_ev, "stdin")
            set_reg(stdout_fd, out_ev, "stdout")
            set_reg(sock_fd, sock_ev, "sock")

            if not (in_ev or out_ev or sock_ev):
                break

            for key, mask in sel.select(timeout=5.0):
                tag = key.data
                if tag == "stdin" and (mask & selectors.EVENT_READ):
                    try:
                        data = os.read(stdin_fd, buf_size)
                    except BlockingIOError:
                        continue
                    except OSError:
                        data = b""
                    if not data:
                        stdin_eof = True
                        if not to_sock and not sock_write_closed:
                            try:
                                sock.shutdown(socket.SHUT_WR)
                            except OSError:
                                pass
                            sock_write_closed = True
                    else:
                        to_sock.extend(data)
                elif tag == "sock":
                    if mask & selectors.EVENT_READ:
                        try:
                            data = sock.recv(buf_size)
                        except BlockingIOError:
                            data = None
                        except OSError:
                            data = b""
                        if data == b"":
                            sock_read_eof = True
                        elif data:
                            to_stdout.extend(data)
                    if (mask & selectors.EVENT_WRITE) and to_sock and not sock_write_closed:
                        try:
                            n = sock.send(to_sock)
                            del to_sock[:n]
                            if stdin_eof and not to_sock:
                                try:
                                    sock.shutdown(socket.SHUT_WR)
                                except OSError:
                                    pass
                                sock_write_closed = True
                        except BlockingIOError:
                            pass
                        except OSError as e:
                            if e.errno in (errno.EPIPE, errno.ECONNRESET, errno.ENOTCONN):
                                sock_write_closed = True
                                to_sock.clear()
                            else:
                                raise
                elif tag == "stdout" and (mask & selectors.EVENT_WRITE) and to_stdout:
                    try:
                        n = os.write(stdout_fd, to_stdout)
                        del to_stdout[:n]
                    except BlockingIOError:
                        pass
                    except OSError as e:
                        if e.errno == errno.EPIPE:
                            stdout_closed = True
                            to_stdout.clear()
                        else:
                            raise
    finally:
        sel.close()


def main() -> None:
    ap = argparse.ArgumentParser(description="SOCKS5 ProxyCommand with Tor user:pw stream isolation")
    ap.add_argument("--proxy", default="", help="Tor SocksPort host:port (default: auto-detect Qubes /qubes-gateway:9050)")
    ap.add_argument("--user", default="", help="SOCKS5 username (default: random unique per invocation)")
    ap.add_argument("--password", default="", help="SOCKS5 password (default: random unique per invocation)")
    ap.add_argument("--timeout", type=float, default=60.0, help="SOCKS5 connect timeout seconds")
    ap.add_argument("host", help="Target hostname, .onion, or IP")
    ap.add_argument("port", type=int, help="Target TCP port")
    args = ap.parse_args()

    if args.proxy:
        p_host, p_port_s = args.proxy.rsplit(":", 1)
        p_port = int(p_port_s)
    else:
        p_host = detect_qubes_gateway()
        p_port = 9150 if args.user else 9050

    user = args.user or f"px-{os.getpid()}-{secrets.token_hex(4)}"
    password = args.password or secrets.token_hex(8)

    sock = socks5_dial(p_host, p_port, args.host, args.port, user, password, args.timeout)
    try:
        relay_stdio(sock)
    finally:
        sock.close()


if __name__ == "__main__":
    main()
