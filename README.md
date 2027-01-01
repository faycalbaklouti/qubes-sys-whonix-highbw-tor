# High-Bandwidth Multi-Circuit Tor on Qubes OS (`sys-whonix`)

High-throughput file transfers over Tor in Qubes OS (`anon-whonix` -> `sys-whonix`), covering both clearnet exit transfers and hidden-service-to-hidden-service (HS-to-HS) v3 onion transfers using RFC 1929 `user:pw` SOCKS5 stream isolation (`IsolateSOCKSAuth`).

Every recommended setting keeps Tor's standard 3-hop exit and 6-hop onion-service path lengths, default Entry Guards, and Whonix's fail-closed firewall intact. Nothing reduces hop count or weakens guard selection.

## Why Stock `sys-whonix` Fails Under 100-Circuit Load

Testing stock Qubes OS 4.3.2 with Whonix 18 (`Tor 0.4.9.11`, `libevent 2.1.12`) reproduced four bottlenecks that trigger `libevent` `Operation not permitted`, `getsockopt()` `No such file or directory`, and `Too many open files` under concurrent `user:pw` stream-isolated load:

| Symptom observed under load | Root cause in stock Qubes OS 4.3.2 + Whonix 18 | Fix |
|---|---|---|
| `[warn] Warning from libevent: Error Operation not permitted (1) while writing response to port; dropping` | `sys-whonix` boots with 500 MiB RAM before Xen ballooning, so Linux sizes `nf_conntrack_max` and `nf_conntrack_buckets` to `3584` and never resizes them. Separately, `nf_conntrack_udp_timeout` is `30s`, shorter than Tor's `60s` circuit timeout. When conntrack overflows or a DNS entry expires after 30s, `whonix-firewall`'s `output` rule `ct state invalid counter reject` rejects Tor's `evdns` UDP reply with `EPERM (1)`. | `options nf_conntrack hashsize=16384` (sets max `65536`), `nf_conntrack_udp_timeout = 120`, and `qvm-prefs sys-whonix memory 2048`. |
| `[warn] getsockopt() failed: No such file or directory` + `Fetching original destination failed. Closing.` | Tor's `TransPort` (`:9040`) calls `getsockopt(SOL_IP, SO_ORIGINAL_DST)` (`src/core/or/connection_edge.c`). Under CPU/circuit stalls or conntrack exhaustion, a transparent connection's conntrack entry expires (`nf_conntrack_tcp_timeout_close = 10s`) or is evicted before `accept()`, causing `getorigdst()` to return `ENOENT`. | Fix conntrack sizing and circuit build stalls, and route bulk apps over explicit SOCKS5h (`:9149` / `:9150` / `:9050`) instead of `TransPort`. |
| `Too many open files` / `Connection reset by peer` at 169 concurrent connections on `127.0.0.1:9050` | On `anon-whonix`, `anon-ws-disable-stacked-tor` forwards `127.0.0.1:9050` via `systemd-socket-proxyd` with soft `RLIMIT_NOFILE = 1024` and default `--connections-max=256`. Each proxied connection uses 6 FDs (2 sockets + 4 splice pipe FDs), exhausting 1024 FDs at 169 connections. | Add `LimitNOFILE=65536` and `--connections-max=4096` to `systemd-unit-files-generator`, or connect directly to `$(qubesdb-read /qubes-gateway):9150` to eliminate userspace proxy copies. |
| 100 concurrent `user:pw` circuits stall at 49-85s median connect latency and collapse throughput | Tor's default `MaxClientCircuitsPending = 32` serializes 100 simultaneous circuit builds (logging >19,000 suppressed notices), tripping CBT reset to 60s and cascading into DNS timeouts. Stock `tcp_max_syn_backlog = 128` also clips burst connects. | Set `MaxClientCircuitsPending 512`, `MaxMemInQueues 1536 MB`, `NumCPUs 4`, and `net.ipv4.tcp_max_syn_backlog = 4096`. |

Full verbatim logs and minimal reproducers are in [`docs/root-cause-libevent-getsockopt.md`](docs/root-cause-libevent-getsockopt.md).

## Repository Layout

- `configs/sys-whonix/` - Whonix-documented `.d/50_user.conf` drop-ins (`torrc.d`, `sysctl.d`, `modprobe.d`, `modules-load.d`, `whonix_firewall.d`, and an HS-to-HS server-side v3 onion service example).
- `configs/anon-whonix/systemd/override.conf` - Workstation `systemd-socket-proxyd` drop-in raising `LimitNOFILE` and `--connections-max`.
- `configs/dom0/qubes-prefs.sh` - Recommended `sys-whonix` `memory`, `maxmem`, and `vcpus` settings.
- `tools/tor-socks-mux.py` - Zero-dependency local SOCKS5 proxy adding per-connection or pooled RFC 1929 `user:pw` stream isolation for unmodified `rclone`, `curl`, `aria2c`, or `lftp`.
- `tools/socks5-proxycmd.py` - Zero-dependency SSH `ProxyCommand` / `RSYNC_CONNECT_PROG` helper with per-worker RFC 1929 `user:pw` isolation and remote ATYP=3 DNS/`.onion` resolution.
- `tools/parallel-rsync-tor.sh` - Parallel multi-file `rsync` over Tor (SSH `aes128-gcm@openssh.com` for clearnet or HS, and `rsync://` daemon mode for lowest-CPU HS-to-HS over Tor v3 E2EE).
- `tools/chunked-tor-transfer.py` - Work-stealing multi-circuit HTTP/HTTPS range downloader that rotates slow-relay stragglers onto fresh circuits and verifies SHA-256.
- `patches/rclone-socks5-isolate.patch` - Minimal `rclone` patch supporting `__SEQ__`, `__RAND__`, `__RUN__`, and `__POOL_N__` credential placeholders natively in `--sftp-socks-proxy`, `--ftp-socks-proxy`, and `--http-proxy` (zero external proxy process).
- `patches/whonix-anon-ws-disable-stacked-tor-nofile.patch` - Upstream candidate patch for `Whonix/anon-ws-disable-stacked-tor`.
- `patches/whonix-anon-gw-conntrack-defaults.patch` - Upstream candidate patch for `Whonix/anon-gw-anonymizer-config`.
- `docs/privacy-analysis.md` - Privacy review of every setting, what can be upstreamed safely to Whonix defaults, and what must remain user-opt-in or avoided.
- `benchmarks/` - Live bare-metal Qubes OS 4.3.2 benchmarks (in progress; see commits as runs complete).

## Quick Usage Examples (Inside `anon-whonix`)

### 1. Unmodified `rclone` via `tor-socks-mux.py`

Start the local stream isolator pointing directly at `sys-whonix`'s `KeepAliveIsolateSOCKSAuth` port (`9149` if configured, or stock `9150`):

```bash
GW=$(qubesdb-read /qubes-gateway)
python3 tools/tor-socks-mux.py --listen 127.0.0.1:9155 --upstream "${GW}:9150" --mode pool --pool-size 32
```

Run unmodified `rclone` over SFTP (clearnet exit or `.onion` HS):

```bash
rclone copy remote:path/ ./local/ \
  --sftp-socks-proxy 127.0.0.1:9155 \
  --sftp-chunk-size 255k \
  --sftp-concurrency 64 \
  --multi-thread-streams 32 \
  --multi-thread-chunk-size 4M \
  --transfers 16
```

For large single-file uploads over SFTP, add `--sftp-multithread-upload`. For HTTP/WebDAV/S3 backends, pass `--http-proxy socks5h://127.0.0.1:9155 --disable-http2` so Go opens separate TCP streams instead of multiplexing over one HTTP/2 connection.

### 2. Patched `rclone` (Zero External Proxy Process)

With `patches/rclone-socks5-isolate.patch` applied, `rclone` expands `__POOL_N__`, `__SEQ__`, `__RAND__`, and `__RUN__` in proxy credentials natively:

```bash
GW=$(qubesdb-read /qubes-gateway)

# SFTP download/upload across 32 sticky isolated Tor circuits:
rclone copy remote:path/ ./local/ \
  --sftp-socks-proxy "slot__POOL_32__:run__RUN__@${GW}:9150" \
  --sftp-chunk-size 255k --sftp-concurrency 64 \
  --multi-thread-streams 32 --multi-thread-chunk-size 4M --transfers 16

# HTTP/HTTPS/S3 across 32 sticky isolated Tor circuits:
rclone copy :http:/blob.bin ./local/ --http-url https://example.com \
  --http-proxy "socks5h://slot__POOL_32__:run__RUN__@${GW}:9150" \
  --disable-http2 --multi-thread-streams 32 --multi-thread-chunk-size 4M
```

### 3. Parallel Multi-File `rsync` (Clearnet SSH & HS-to-HS)

```bash
# Clearnet exit or double-encrypted HS-to-HS over SSH (hardware AES-GCM, no compression):
./tools/parallel-rsync-tor.sh -j 32 --mode ssh --ssh-key ~/.ssh/id_ed25519 --ssh-port 22 \
  --whole-file --direction pull --remote user@example.onion:/srv/data/ --local ./out/

# HS-to-HS lowest-CPU mode over Tor v3 E2EE (rsync:// daemon; .onion targets only):
./tools/parallel-rsync-tor.sh -j 32 --mode daemon --password-file ~/.rsync.pass \
  --whole-file --direction pull --remote rsync://user@example.onion:873/data/ --local ./out/
```

Note that Whonix-Workstation wraps `/usr/bin/ssh` with `uwt` (`torsocks` on port `9106`), which collapses all SSH sessions onto one static port. `parallel-rsync-tor.sh` invokes `/usr/bin/ssh.anondist-orig` directly with a custom `ProxyCommand` so every worker uses its own Tor `user:pw` circuit cleanly.

## Bare-Metal Verification Status

- Stock failure reproductions (`libevent` `EPERM`, `getsockopt` `ENOENT`, `systemd-socket-proxyd` 169-connection `EMFILE`, and `MaxClientCircuitsPending=32` stall) were verified live on Qubes OS 4.3.2 (`Whonix 18`, `Tor 0.4.9.11`).
- Full bare-metal Qubes OS 4.3.2 throughput scaling curves (`1` to `100` circuits, clearnet baseline vs Tor exit vs HS-to-HS, `rclone`, `rsync`, and per-component CPU/crypto overhead measurements) are being run on bare metal (Intel Xeon E-2274G, 32 GB ECC, 10GbE, KSM off) and will be added to `benchmarks/bare-metal-qubes-4.3.2/` and `docs/cpu-and-crypto-overhead.md`.

Written with AI assistance: code, configurations, diagnostics, and documentation drafted and tested with automated harnesses on live Qubes OS 4.3.2 environments.
