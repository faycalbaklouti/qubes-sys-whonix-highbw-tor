# High-Bandwidth Multi-Circuit Tor on Qubes OS (`sys-whonix`)

Bare-metal tested configurations, root-cause diagnostics, upstream patches, and `rclone`/`rsync` transfer tools for sustained high-bandwidth Tor transfers in Qubes OS (`anon-whonix` -> `sys-whonix`), covering both clearnet exit and hidden-service-to-hidden-service (HS-to-HS) v3 onion transfers with RFC 1929 `user:pw` stream isolation (`IsolateSOCKSAuth`).

Every recommended setting keeps Tor's standard 3-hop exit and 6-hop `.onion` path lengths, default Entry Guards, and Whonix's fail-closed firewall intact. Nothing reduces hop count or weakens guard selection.

## Bare-Metal Qubes OS 4.3.2 Benchmark Highlights

Measured on bare-metal Qubes OS 4.3.2 (`Xen 4.19.5`, `kernel 6.18.51-1.qubes.fc41`, Intel Xeon E-2274G @ 4.00 GHz, 4 physical cores with `smt=off`, 32 GiB ECC, 10GbE Intel X550, Samsung PM983 NVMe, KSM=0, `whonix-gateway-18` / `whonix-workstation-18`, `Tor 0.4.9.11`). Direct clearnet reference (`sys-firewall` -> same-region 10GbE HTTP server, 128 MiB): `2.20 Gbps` (`262.3 MiB/s`).

| Scenario (live public Tor network) | Setup | Sustained Speed | Circuits / Exits | Tor CPU | Retries / Errors |
|---|---|---:|---|---:|---|
| Clearnet Exit, stock `sys-whonix` `w=1` | 1 stream (16 MiB) | `32.01 Mbps` | 1 | `24.5%` of 1 core | `0` |
| Clearnet Exit, stock `sys-whonix` `w=100` | 100 streams, stock Tor `0.4.9.11` | `11.44 Mbps` (46.9s, CBT reset) | 100 (serialized at 32) | `64.1%` of 1 core (`30.4s`) | CBT reset, 25s+ stalls |
| Clearnet Exit, tuned `sys-whonix` `w=32`/`w=48` (unpatched Tor) | `MaxClientCircuitsPending 512`, no dial gate | **`0.00 Mbps` (100s freeze)** | `0/32`, `0/48` | **`99.7%` of 1 core (`100s`)** | Tor `#40547` CPU lockup |
| Clearnet Exit, tuned `sys-whonix` `w=16` (`Conflux=auto`) | 2 MiB work-stealing chunks (128 MiB) | **`137.25 Mbps`** (`16.36 MiB/s`) | 16 / 16 exits | `24.7%` of 1 core | `0` |
| Clearnet Exit, tuned `sys-whonix` `w=16` (`Conflux=0`) | 2 MiB work-stealing chunks (128 MiB) | **`275.49 Mbps`** (`32.84 MiB/s` steady) | 16 / 16 exits | `~29 ms/MiB` | `0` |
| **Clearnet Exit, UNMODIFIED stock Tor `:9050` + `handshake_gate=4`** | **100 streams, 256 MiB, zero Tor patch!** | **`234.79 Mbps`** (`27.99 MiB/s`) | **100 / 85 exits** | **`48%` of 1 core (`52 ms/MiB`)** | **`0` retries, `0` errors** |
| **Clearnet Exit, PATCHED Tor (`circuitbuild.c` fix `#40547`)** | **100 streams (`Conflux=0`), no gate** | **`145.57 Mbps`** (`17.35 MiB/s`, `4.96s` warm) | **100 / 88 exits** | **`51%` of 1 core (`6.56s`)** | **`0` retries, `0` errors** |
| HS-to-HS 6-hop v3 Onion, single circuit | 1 stream (64 MiB) | `5.94 Mbps` (`0.71 MiB/s`) | 1 | `7.4%` (`105 ms/MiB`) | `0` |
| **HS-to-HS 6-hop v3 Onion, `4x` stock Tor (same guards) + `gate=4`** | **32 streams (128 MiB)** | **`43.94 Mbps`** (`5.24 MiB/s`, **7.4x**) | **32** | **`22%` total across 4** | **`0` retries** |
| HS-to-HS `rsync` over SSH (`-j 1` baseline, 64x1 MiB) | `aes128-gcm`, 1 circuit | `6.06 Mbps` (`88.66s`) | 1 | `23.6s` gw / `21.2s` ws | `0` |
| **HS-to-HS `rsync://` daemon (`-j 16`, Tor v3 E2EE only, 64x1 MiB)** | **No double SSH crypto (`.onion` only)** | **`22.28 Mbps`** (`24.09s`, **3.7x**) | **16** | **`10.9s` gw / `11.0s` ws (-50% CPU)** | **`0`** |
| Clearnet `rsync` over SSH (`-j 1` vs `-j 16`, 64x1 MiB) | `aes128-gcm`, `--whole-file` | `27.15` -> **`36.35 Mbps`** | 1 -> 16 | `10.6s` -> `6.1s` gw CPU | `0` |
| Clearnet `rclone-tor-iso` HTTP `w=16` (`127.0.0.1:9050` vs direct `$GW:9149`) | 128 MiB SHA-256 verified | `22.38` -> **`31.45 Mbps`** | 16 | `22.7s` -> **`10.4s` ws CPU (-54%)** | `0` |

Full raw JSON logs are in [`benchmarks/bare-metal-qubes-4.3.2/`](benchmarks/bare-metal-qubes-4.3.2/), and the per-VM CPU & crypto analysis is in [`docs/cpu-and-crypto-overhead.md`](docs/cpu-and-crypto-overhead.md).

## Root Causes Found Under 100-Circuit Load

Testing stock Qubes OS 4.3.2 + Whonix 18 reproduced **five** interacting bottlenecks (full verbatim traces in [`docs/root-cause-libevent-getsockopt.md`](docs/root-cause-libevent-getsockopt.md)):

1. **Upstream Tor `O(N_exits * K_pending * N_circuits)` 100% 1-Core CPU Freeze ([`tpo/core/tor#40547`](https://gitlab.torproject.org/tpo/core/tor/-/issues/40547)):**
   `choose_good_exit_server_general()` (`src/core/or/circuitbuild.c:1773-1812`) calls `ap_stream_wants_exit_attention()` -> `circuit_stream_is_being_handled()` (scanning all origin circuits) inside the ~10,153-relay loop for every pending stream. On bare metal, one call took `63 ms` at 1 pending stream, `701 ms` at 12, and `1,387 ms` at 24 — freezing Tor's single main thread at `99.7%` CPU for 60–100s at `w >= 32–48`, cascading into false `Guard is failing` notices, CBT 60s resets, `3 different places giving up`, `getsockopt()` `ENOENT`, and `libevent` `EPERM`.
   - **Workaround without modifying Tor:** Gate concurrent upstream `SOCKS5 CONNECT` handshakes to `4` at a time (`tor-socks-mux.py --max-concurrent-dials 4`) while letting all 100 established streams transfer concurrently (`234.79 Mbps`, `0` retries on stock Tor `0.4.9.11`), and use `:9050` rather than `KeepAliveIsolateSOCKSAuth` (`:9150`) for one-shot rotating credentials so finished circuits close.
   - **C Fix:** [`patches/tor-fix-exit-select-cubic-cpu.patch`](patches/tor-fix-exit-select-cubic-cpu.patch) hoists `ap_stream_wants_exit_attention()` out of the relay loop and deduplicates identical targets.
2. **Qubes 500 MiB Boot-RAM Conntrack Ceiling (`nf_conntrack_max = 3584`):**
   Linux sizes `nf_conntrack_buckets` and `nf_conntrack_max` from initial boot RAM (`500 MiB` -> `3584`) and never resizes them when Xen balloons `sys-whonix` to 4 GiB. Under churn this causes `nf_conntrack: table full, dropping packet`, `libevent` `EPERM`, and `TransPort` `getsockopt()` `ENOENT`.
3. **30s UDP Conntrack Expiry (`nf_conntrack_udp_timeout = 30`) vs Tor 60s CBT:**
   Even when conntrack is not full (`207/65536`), any `DNSPort :5300` UDP reply taking `>30s` expires its conntrack entry and hits `whonix-firewall`'s `ct state invalid counter reject` -> `[warn] Warning from libevent: Error Operation not permitted (1) while writing response to port; dropping`.
4. **10s `TransPort` CLOSE Timeout (`nf_conntrack_tcp_timeout_close = 10`):**
   When Tor's main thread stalls and a redirected `TransPort :9040` socket waits >10s after client close/abort, `getsockopt(SOL_IP, SO_ORIGINAL_DST)` fails with `ENOENT` -> `[warn] getsockopt() failed: No such file or directory` / `Fetching original destination failed. Closing.`.
5. **Workstation `systemd-socket-proxyd` FD Exhaustion at 169 Connections (`anon-ws-disable-stacked-tor`):**
   Stock `127.0.0.1:9050` and `:9150` forwarders run with soft `RLIMIT_NOFILE = 1024` and default `--connections-max=256`. At 6 FDs per connection (2 sockets + 4 splice pipes), connections fail with `Too many open files` at connection 170 (`169/300` ok on bare metal -> `300/300` ok after patch). Bypassing `systemd-socket-proxyd` by connecting directly to `$(qubesdb-read /qubes-gateway):9050` (or `:9149`) also cuts `anon-whonix` CPU by 54%.

## Repository Layout

- `configs/dom0/qubes-prefs.sh` - Set `sys-whonix` `memory=2048`, `maxmem=4000`, `vcpus=4`.
- `configs/sys-whonix/` - Whonix-documented drop-ins (`torrc.d/50_user.conf`, `sysctl.d/50_user.conf`, `modules-load.d/50_user.conf`, `modprobe.d/50_user.conf`, `whonix_firewall.d/50_user.conf`), AppVM cold-boot persistence script (`rc.local` — note `qubes-bind-dirs` runs too late for `sysctl`/`whonix-firewall`), optional guard-pinned multi-instance launcher (`multi-instance-tor.sh`), and server-side v3 Onion Service config (`hs-server-example.conf`).
- `configs/anon-whonix/systemd/` - Separate `port_9050-override.conf` and `port_9150-override.conf` raising `LimitNOFILE=65536` and `--connections-max=4096`.
- `tools/tor-socks-mux.py` - Zero-dependency local SOCKS5 isolator with `--max-concurrent-dials 4` (works around Tor `#40547` for unmodified clients), `per-conn` / `pool` modes, and comma-separated multi-upstream port round-robin.
- `tools/socks5-proxycmd.py` - Zero-dependency SSH `ProxyCommand` / `RSYNC_CONNECT_PROG` helper with RFC 1929 `user:pw` isolation and full-duplex half-close handling.
- `tools/parallel-rsync-tor.sh` - Byte-preserving (`--from0`) parallel multi-file `rsync` over Tor (SSH `aes128-gcm@openssh.com` for clearnet/HS, and `rsync://` daemon for low-CPU HS-to-HS over Tor v3 E2EE).
- `tools/chunked-tor-transfer.py` - Work-stealing multi-circuit HTTP/HTTPS range downloader with strict HTTP 206 `Content-Range` validation, `--handshake-gate 4`, slow-circuit rotation, atomic output publish, and SHA-256 verification.
- `patches/whonix-anon-ws-disable-stacked-tor-nofile.patch` - Upstream Whonix patch fixing the 169-connection `EMFILE` crash across the generator and all 11 shipped SOCKS `.service` units (control-port `9051` units untouched).
- `patches/whonix-anon-gw-conntrack-defaults.patch` - Upstream Whonix patch setting `nf_conntrack_buckets=16384`, `nf_conntrack_max=65536`, `nf_conntrack_udp_timeout=120`, and `tcp_max_syn_backlog=4096`.
- `patches/tor-fix-exit-select-cubic-cpu.patch` - Upstream Tor patch fixing `choose_good_exit_server_general()` (`tpo/core/tor#40547`).
- `patches/rclone-socks5-isolate.patch` - Minimal `rclone` patch supporting `__SEQ__`, `__RAND__`, `__RUN__`, and `__POOL_N__` credential placeholders natively in `--sftp-socks-proxy`, `--ftp-socks-proxy`, and `--http-proxy`.
- `docs/root-cause-libevent-getsockopt.md` - Verbatim error traces, kernel/Tor source lines, and cold-boot findings.
- `docs/cpu-and-crypto-overhead.md` - Bare-metal per-VM CPU, Tor thread profiling, onion crypto `ms/MiB`, and circuit-count scaling.
- `docs/privacy-analysis.md` - Classification of upstream-safe Whonix defaults vs opt-in drop-ins vs unsafe settings to avoid.
- `benchmarks/bare-metal-qubes-4.3.2/` - Raw scrubbed JSON captures from every bare-metal run.

## Quick Start (Inside `anon-whonix`, Unmodified Stock Tor)

### 1. Unmodified `rclone` (including Debian 13 / Whonix 18 `rclone 1.60.1`) via `tor-socks-mux.py`

Start `tor-socks-mux.py` with `--max-concurrent-dials 4` pointing directly at `sys-whonix`:

```bash
GW=$(qubesdb-read /qubes-gateway)
python3 tools/tor-socks-mux.py \
  --listen 127.0.0.1:9155 \
  --upstream "${GW}:9050" \
  --mode pool --pool-size 16 \
  --max-concurrent-dials 4
```

Then run stock `rclone` (note: Debian 13's packaged `rclone 1.60.1` uses `ALL_PROXY`/`HTTP_PROXY` rather than `--http-proxy` and does not have `--multi-thread-chunk-size`):

```bash
# HTTP download (stock Debian rclone 1.60.1):
ALL_PROXY=socks5h://127.0.0.1:9155 HTTP_PROXY=socks5h://127.0.0.1:9155 \
  rclone copyto :http:/file.bin ./file.bin --http-url https://example.com \
  --disable-http2 --disable-http-keep-alives --multi-thread-streams 16

# SFTP download/upload (clearnet exit or .onion HS):
rclone copy remote:path/ ./local/ \
  --sftp-socks-proxy 127.0.0.1:9155 \
  --sftp-ciphers aes128-gcm@openssh.com \
  --sftp-chunk-size 255k --sftp-concurrency 64 \
  --multi-thread-streams 16 --transfers 16
```

### 2. Patched `rclone` (Zero External Proxy Process)

With `patches/rclone-socks5-isolate.patch` applied to upstream `rclone` (v1.77+):

```bash
GW=$(qubesdb-read /qubes-gateway)
rclone copy remote:path/ ./local/ \
  --sftp-socks-proxy "slot__POOL_16__:run__RUN__@${GW}:9149" \
  --sftp-ciphers aes128-gcm@openssh.com \
  --sftp-chunk-size 255k --sftp-concurrency 64 \
  --multi-thread-streams 16 --multi-thread-chunk-size 4M --transfers 16
```

Add `--sftp-multithread-upload` for parallel large-file SFTP uploads.

### 3. Parallel Multi-File `rsync` (Clearnet SSH & Low-CPU HS-to-HS)

```bash
# Clearnet exit or double-encrypted HS-to-HS over SSH (bypasses Whonix uwt via ssh.anondist-orig):
./tools/parallel-rsync-tor.sh -j 16 --mode ssh --ssh-key ~/.ssh/id_ed25519 \
  --ssh-port 22 --whole-file --direction pull \
  --remote user@example.onion:/srv/data/ --local ./out/

# HS-to-HS lowest-CPU mode over Tor v3 E2EE (rsync:// daemon; .onion targets only):
./tools/parallel-rsync-tor.sh -j 16 --mode daemon --password-file ~/.rsync.pass \
  --whole-file --direction pull \
  --remote rsync://user@example.onion:873/data/ --local ./out/
```

### 4. Work-Stealing Single-File Bulk Downloader (`137–275 Mbps` Clearnet, `32–44 Mbps` HS-to-HS)

```bash
GW=$(qubesdb-read /qubes-gateway)
python3 tools/chunked-tor-transfer.py https://example.com/large.iso \
  -o ./large.iso -w 16 --chunk-mb 2 --handshake-gate 4 --proxy "${GW}:9149"
```

Written with AI assistance: configurations, patches, tools, bare-metal benchmarks, and documentation developed and verified on live Qubes OS 4.3.2 hardware.
