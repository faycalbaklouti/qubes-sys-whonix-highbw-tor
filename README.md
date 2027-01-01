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

Full raw JSON logs are in [`benchmarks/bare-metal-qubes-4.3.2/`](benchmarks/bare-metal-qubes-4.3.2/) (including [`clean_sys_whonix_max.json`](benchmarks/bare-metal-qubes-4.3.2/clean_sys_whonix_max.json)), [`benchmarks/speed-breakthrough-lab/results.json`](benchmarks/speed-breakthrough-lab/results.json), and [`benchmarks/speed-breakthrough-lab/stock-tor-1g.json`](benchmarks/speed-breakthrough-lab/stock-tor-1g.json), and the per-VM CPU & crypto analysis is in [`docs/cpu-and-crypto-overhead.md`](docs/cpu-and-crypto-overhead.md).

## Clean, Unmodified `sys-whonix` Max Bandwidth (Bare-Metal Qubes OS 4.3.2, Zero Gateway Changes)

To measure the maximum bandwidth achievable on a **100% clean, untouched stock `sys-whonix`** (`memory=500`, `maxmem=4000`, `vcpus=2`, stock `nf_conntrack_max=3584`, stock `udp_timeout=30`, stock `MaxClientCircuitsPending=32`, stock `ConfluxEnabled=auto`, stock `Tor 0.4.9.11`, zero edits to `dom0`, `sys-whonix`, or `anon-whonix`), we ran [`tools/fast-tor-get.go`](tools/fast-tor-get.go) (`--handshake-gate 3`, `--pipeline 2`, `2–4 MiB` adaptive chunks, SHA-256 verified) on bare-metal Qubes OS 4.3.2 (`Xen 4.19.5`, `KSM=0`, Intel Xeon E-2274G @ 4.00 GHz, direct `sys-firewall` clearnet reference: `3,273.98 Mbps` / `390.29 MiB/s`):

| Untouched Clean `sys-whonix` Test (zero config changes on gateway/workstation) | Size | Wall | End-to-End | 1s Peak | Tor CPU (1c) | `ct` / `3584` | Warnings / Leaks |
|---|---:|---:|---:|---:|---:|---:|---|
| Stock `127.0.0.1:9050` (`systemd-socket-proxyd`), `w=16` | `256 MiB` | `10.36s` | **`207.35 Mbps`** | `331.64 Mbps` | `36.2%` | `134/3584` | `0` warns |
| Direct `$GW:9050`, `w=1` (single Conflux circuit) | `128 MiB` | `62.29s` | `17.24 Mbps` | `27.59 Mbps` | `13.9%` | `74/3584` | `0` warns |
| Direct `$GW:9050`, `w=4` | `256 MiB` | `36.19s` | `59.33 Mbps` | `102.61 Mbps` | `32.4%` | `24/3584` | `0` warns |
| Direct `$GW:9050`, `w=8` | `256 MiB` | `20.33s` | `105.63 Mbps` | `169.73 Mbps` | `33.1%` | `36/3584` | `0` warns |
| Direct `$GW:9050`, `w=12` | `256 MiB` | `14.38s` | `149.33 Mbps` | `267.37 Mbps` | `30.4%` | `49/3584` | `0` warns |
| Direct `$GW:9050`, `w=16` | `512 MiB` | `18.28s` | **`235.00 Mbps`** | `368.91 Mbps` | `40.5%` | `46/3584` | `0` warns |
| **Direct `$GW:9050`, `w=24` (clean `sys-whonix` peak)** | **`512 MiB`** | **`17.12s`** | **`250.87 Mbps`** (`29.91 MiB/s`) | **`409.43 Mbps`** | **`41.3%`** | **`71/3584`** | **`0` warns, `0` leaks** |
| Direct `$GW:9050`, `w=32` (past Conflux sweet spot) | `256 MiB` | `10.53s` | `203.95 Mbps` | `362.93 Mbps` | `45.0%` | `109/3584` | `0` warns |
| 6-Hop HS-to-HS (1 HS backend), `w=16` | `128 MiB` | `22.31s` | **`48.12 Mbps`** | `95.67 Mbps` | `38.7%` | `71/3584` | `0` warns |
| **6-Hop HS-to-HS (8-Backend Multi-HS), `w=24`** | **`256 MiB`** | **`24.97s`** | **`85.99 Mbps`** | **`188.00 Mbps`** | **`40.9%`** | **`103/3584`** | **`0` warns, `0` leaks** |
| *Same bare-metal Qubes host with 2x Split-Guard stock Tor (same 2 natural guards, ZERO extra guards), `w=36`, 1 GiB* | `1 GiB` | `30.23s` | **`284.15 Mbps`** (`33.87 MiB/s`) | **`453.84 Mbps`** | `0.50` cores | — | `0` leaks |
| *Same bare-metal Qubes host with 2x Split-Guard stock Tor, 6-Hop 8-Backend Multi-HS, `w=48`* | `256 MiB` | `16.74s` | **`128.28 Mbps`** (`15.29 MiB/s`) | **`242.37 Mbps`** | `0.55` cores | — | `0` leaks (+49% vs clean) |

Why clean, untouched `sys-whonix` reaches **251 Mbps sustained (`409 Mbps` peak)** with **zero** conntrack/Tor errors: stock Tor `0.4.9.11` runs `ConfluxEnabled auto`, whose guard-exclusion logic automatically spans both Primary Guards; keeping dials gated at `--handshake-gate 3` avoids `#40547` freezes; using `socks5h` ATYP=0x03 keeps UDP `:5300` at zero; and reusing HTTP/1.1 pipelined connections keeps conntrack under `135/3584`. Raw data: [`benchmarks/bare-metal-qubes-4.3.2/clean_sys_whonix_max.json`](benchmarks/bare-metal-qubes-4.3.2/clean_sys_whonix_max.json).

## Pushing Even Higher — With ZERO Tor Code Modifications (`301–416 Mbps` Zero Extra Guards, `171 Mbps` 6-Hop HS, `616 Mbps / 1.22 Gbps` Peak Opt-In)

Using **100% unmodified stock `/usr/bin/tor 0.4.9.11`** (zero Tor C patches, standard 3-hop Clearnet Exit and 6-hop v3 Onion Service circuits) with [`tools/fast-tor-get.go`](tools/fast-tor-get.go) (compiled Go zero-RTT HTTP/1.1 pipelining `--pipeline 2`, adaptive `2–4 MiB` chunks, per-proxy slow-circuit eviction, warm-only tail hedging, and instant `context` cancellation on completion):

### Sustained 512 MiB / 1 GiB Results (100% Unmodified Stock `/usr/bin/tor 0.4.9.11`, SHA-256 Verified)

Direct clearnet reference against the Go RAM HTTP server (8 streams, 512 MiB): `2,486.41 Mbps` (`296.40 MiB/s`).

| Configuration (100% unmodified stock Tor `0.4.9.11`, zero hop reduction) | Size | Wall | End-to-End Rate | 1s Peak | Tor CPU | Notes |
|---|---:|---:|---:|---:|---:|---|
| **100% CLEAN stock 1x Tor (`0` torrc changes, `Conflux=auto`, `MaxPending=32`, `w=16`)** | `512 MiB` | `14.26s` | **`301.14 Mbps`** (`35.90 MiB/s`) | `400.92 Mbps` | `0.36` cores | `0` retries; Conflux uses both primary guards automatically |
| **100% CLEAN stock 1x Tor (`0` torrc changes, `Conflux=auto`, `MaxPending=32`, `w=16`)** | `1 GiB` | `29.27s` | **`293.49 Mbps`** (`34.99 MiB/s`) | `360.98 Mbps` | `0.32` cores | Full 1 GiB sustained on untouched stock Tor |
| **2x Split-Guard stock Tor (same 2 natural Primary Guards, ZERO extra guards), `Vanilla`, `w=36`** | `1 GiB` | `20.64s` | **`416.26 Mbps`** (`49.62 MiB/s`) | **`577.66 Mbps`** | `0.50` cores | `0` retries; 1 TCP conn/guard (`< DoSCircuitCreationMinConnections=2`) |
| **6-Hop HS-to-HS: 8-Backend stock Tor HS Cluster <-> 2x Split-Guard stock Tor (`w=64`)** | `512 MiB` | `25.17s` | **`170.64 Mbps`** (`20.34 MiB/s`) | **`302.46 Mbps`** | `0.38` cores | **ZERO extra client guards; 28.7x single 6-hop circuit; `0` retries** |
| **4x Split-Guard stock Tor (opt-in 4 guards), `Vanilla`, `w=64`** | `1 GiB` | `14.30s` | **`600.86 Mbps`** (`71.63 MiB/s`) | **`922.83 Mbps`** | `0.96` cores | Explicit guard trade-off `1-(1-f)^4` |
| **6-Hop HS-to-HS: 8-Backend stock Tor HS Cluster <-> 4x Split-Guard stock Tor (`w=80`)** | `512 MiB` | `19.44s` | **`220.89 Mbps`** (`26.33 MiB/s`) | **`431.61 Mbps`** | `0.66` cores | Explicit opt-in 4-guard client ceiling |
| **8x Split-Guard stock Tor (opt-in 8 guards), `Vanilla`, `w=96`** | `1 GiB` | `13.94s` | **`616.17 Mbps`** (`73.45 MiB/s`) | **`1,061–1,223 Mbps`** | `1.05` cores | **>1 Gbps 1s bursts on live 3-hop stock Tor** |
| `rclone-tor-iso` v4 HTTP over 2x Split-Guard stock Tor (`gate=4`) | `512 MiB` | `23.35s` | **`183.95–207.74 Mbps`** | — | — | Keep-alive fixed via `DialContext` + `MIN_KIBS=300` |
| `rclone-tor-iso` v4 SFTP Clearnet / 6-Hop HS (bounded `ReadAt` + dead-conn kill) | `128 MiB` | `24.2s` / `58.1s` | **`44.38`** / **`18.48 Mbps`** | — | — | Eliminates **6.85x** stock `rclone` SFTP `WriteTo` wire over-read (`219.29 -> 32.07 MiB` on 32 MiB file) |

Further profiling against live Tor consensus parameters uncovered four additional bottlenecks limiting single-process bulk Tor transfers — and removing them pushed real 3-hop Clearnet transfers to **`341.61 Mbps`** (**49.0% of direct 696.9 Mbps clearnet speed** with **zero extra Entry Guards**) and 6-hop HS-to-HS v3 onion transfers to **`141.38 Mbps`**:

1. **Split-Guard 1-per-Primary-Guard Architecture (avoids Guard DoS throttling + doubles Guard bandwidth with ZERO extra guards):**
   Live Tor consensus enforces `DoSCircuitCreationEnabled=1`, `DoSCircuitCreationMinConnections=2`, `DoSCircuitCreationBurst=60`, `DoSCircuitCreationRate=2`, and `guard-n-primary-guards-to-use=2`. Running `N` Tor daemons all connected to the *same* Guard opens `>=2` concurrent TCP connections to that Guard and trips the Guard's circuit-creation DoS rate limiter (2 circ/s). Instead, [`configs/sys-whonix/multi-instance-tor.sh`](configs/sys-whonix/multi-instance-tor.sh) launches **2 Tor daemons pinned 1-to-1 to your 2 existing Primary Guards** (Daemon 0 -> Guard #1 on Core 0, Daemon 1 -> Guard #2 on Core 1): zero extra guards, only 1 TCP connection per Guard (`< 2`), 2 CPU cores in parallel, and both Primary Guard uplinks active simultaneously (`222.71 Mbps` -> **`341.61 Mbps`**).
2. **`KISTSchedRunInterval 1` (client KIST fallback fix):**
   Live Tor consensus sets `KISTSchedRunInterval=3` for relays, but leaves `KISTSchedRunIntervalClient` unset, so clients fall back to `10 ms` (`scheduler_kist.c:828`). Lowering `KISTSchedRunInterval 1` (or `Schedulers Vanilla`) raised single-guard 256 MiB throughput from `222.71` -> `234.69` (`+5.4%`) / `239.94 Mbps` (`+7.7%`) with zero privacy change.
3. **Active Slow-Circuit Eviction + Speculative Tail Hedging (`tools/chunked-tor-transfer.py`):**
   Tor relay bandwidth is heavy-tailed; one 200 KiB/s exit drags a 300 Mbps transfer down to 10-20 Mbps. Evicting circuits slower than `max(min_kibs, 25% of peer median)` after 3s and racing idle fast circuits on the final in-flight chunks completely eliminates slow-relay tail stalls (`0` retries, SHA-256 verified).
4. **Horizontal HS Scaling (Onionbalance v3 / Multi-Backend HS Cluster) for 6-Hop HS-to-HS:**
   A single v3 Onion Service daemon is capped by 1 server-side Guard and 1 server-side CPU core (~30-44 Mbps). Striping across **4 independent 6-hop v3 Onion Service backends** (the official Onionbalance v3 horizontal scaling model) paired with a 2x Split-Guard client (zero extra client guards!) jumped 256 MiB 6-hop HS-to-HS from `30.67 Mbps` -> **`141.38 Mbps` (`16.85 MiB/s`, 24x single-circuit, `0` retries)**.

### Live Speed-Breakthrough Matrix (256 MiB SHA-256 Verified, 10GbE Cross-Provider Clearnet Ref: `696.85 Mbps`)

| Configuration (standard 3-hop exit / 6-hop `.onion`, zero hop reduction) | Wall (256 MiB) | End-to-End Rate | % of Clearnet | Notes |
|---|---:|---:|---:|---|
| Direct Clearnet (`curl`, no Tor) | `3.08s` | `696.85 Mbps` (`83.07 MiB/s`) | `100%` | Cross-provider baseline |
| 1x Guard, `KIST=10ms` (stock client fallback), `w=24` hedged | `9.64s` | `222.71 Mbps` (`26.55 MiB/s`) | `32.0%` | `0` retries |
| 1x Guard, `KIST=1ms`, `w=24` hedged | `9.15s` | `234.69 Mbps` (`27.98 MiB/s`) | `33.7%` | `+5.4%`, `0` retries |
| 1x Guard, `Schedulers Vanilla`, `w=24` hedged | `8.95s` | `239.94 Mbps` (`28.60 MiB/s`) | `34.4%` | `+7.7%`, `0` retries |
| **2x Split-Guard (ZERO extra guards, 1 conn/guard), `KIST=1ms`, `w=32` hedged** | **`6.29s`** | **`341.61 Mbps`** (`40.72 MiB/s`) | **`49.0%`** | **Same 2 primary guards as stock Tor; `0` retries** |
| **4x Split-Guard (opt-in 4 guards, 4 cores), `KIST=1ms`, `w=64` hedged** | **`4.87s`** | **`440.69 Mbps`** (`52.53 MiB/s`) | **`63.2%`** | **Opt-in guard-exposure trade-off `1-(1-f)^4`; `0` retries** |
| 8x Split-Guard (opt-in 8 guards, 8 cores), `KIST=1ms`, `w=96` hedged | `5.43s` | `395.73 Mbps` (`47.17 MiB/s`) | `56.8%` | Diminishing returns past 4 guards |
| **6-Hop HS-to-HS: 4-Backend Multi-HS (Onionbalance arch) <-> 2x Split-Guard Client (`w=48`)** | **`15.19s`** | **`141.38 Mbps`** (`16.85 MiB/s`) | — | **ZERO extra client guards; 24x single 6-hop circuit; `0` retries** |
| **`rclone-tor-iso` v4 HTTP (keep-alive ON via `DialContext` + 2x Split-Guard + `MIN_KIBS=300`)** | **`10.34s`** | **`207.74 Mbps`** (`24.77 MiB/s`) | **`29.8%`** | **6.6x faster than v1 (`31.45 Mbps`); SHA-256 verified** |
| **`rclone-tor-iso` v4 SFTP Clearnet / 6-Hop HS (bounded `ReadAt` + dead-conn kill, 128 MiB)** | `24.2s` / `58.1s` | **`44.38`** / **`18.48 Mbps`** | — | **3.0x Clearnet (`14.72`) & 3.45x HS (`5.36`); SHA-256 verified** |

## Root Causes Found Under 100-Circuit Load

Testing stock Qubes OS 4.3.2 + Whonix 18 reproduced **five** interacting bottlenecks (full verbatim traces in [`docs/root-cause-libevent-getsockopt.md`](docs/root-cause-libevent-getsockopt.md)):

1. **Upstream Tor `O(N_exits * K_pending * N_circuits)` 100% 1-Core CPU Freeze ([`tpo/core/tor#40547`](https://gitlab.torproject.org/tpo/core/tor/-/issues/40547)):**
   `choose_good_exit_server_general()` (`src/core/or/circuitbuild.c:1773-1812`) calls `ap_stream_wants_exit_attention()` -> `circuit_stream_is_being_handled()` (scanning all origin circuits) inside the ~10,153-relay loop for every pending stream. On bare metal, one call took `63 ms` at 1 pending stream, `701 ms` at 12, and `1,387 ms` at 24 — freezing Tor's single main thread at `99.7%` CPU for 60–100s at `w >= 32–48`, cascading into false `Guard is failing` notices, CBT 60s resets, `3 different places giving up`, `getsockopt()` `ENOENT`, and `libevent` `EPERM`.
   - **Workaround without modifying Tor:** Gate concurrent upstream `SOCKS5 CONNECT` handshakes to `4` at a time (`tor-socks-mux.py --max-concurrent-dials 4`) while letting all 100 established streams transfer concurrently (`234.79 Mbps`, `0` retries on stock Tor `0.4.9.11`), and use `:9050` rather than `KeepAliveIsolateSOCKSAuth` (`:9150`) for one-shot rotating credentials so finished circuits close.
   - **C Fix:** [`patches/tor-fix-exit-select-cubic-cpu.patch`](patches/tor-fix-exit-select-cubic-cpu.patch) hoists `ap_stream_wants_exit_attention()` out of the relay loop and deduplicates identical targets.
2. **Qubes 500 MiB Boot-RAM Conntrack Ceiling (`nf_conntrack_max = 3584`):**
   Linux sizes `nf_conntrack_buckets` and `nf_conntrack_max` from initial boot RAM (`500 MiB` -> `3584`) and never resizes them when Xen balloons `sys-whonix` to 4 GiB. Under churn this causes `nf_conntrack: table full, dropping packet`, `libevent` `EPERM`, and `TransPort` `getsockopt()` `ENOENT`.
3. **30s UDP Conntrack Expiry (`nf_conntrack_udp_timeout = 30`) + Qubes-Whonix `DNSPort :5300` `sk_uid = 0` Reject Bug:**
   Even when conntrack has ample free slots (`1021/65536`, `ct state invalid` delta `0`), `tor@default.service` starts `/usr/bin/tor` as `root`, and `tor/src/app/config/config.c:1952-1957` opens listeners (`DNSPort :5300`) *before* dropping privileges (`options_switch_id()` to `debian-tor`). Linux permanently stamps `sk_uid = 0` (`root`) on the `DNSPort` UDP socket (`/proc/net/udp` confirms `uid=0` while Tor runs as `debian-tor`). Unlike VirtualBox/KVM Whonix, Qubes-Whonix `whonix-gateway-firewall` sets `NON_TOR_GATEWAY=""`. When a UDP DNS reply arrives after its conntrack entry expires (`30s` default vs Tor's 60s CBT / 3x60s retry window), it misses `ct state established`, misses `meta skuid <debian-tor>` (`sk_uid == 0`), and hits the final catch-all `inet filter output counter reject` (`EPERM (1)`) -> `[warn] Warning from libevent: Error Operation not permitted (1) while writing response to port; dropping`. This especially impacts non-Whonix Qubes AppVMs (Fedora/Debian) routed through `sys-whonix`.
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
- `tools/fast-tor-get.go` - Zero-dependency compiled Go pipelined (`--pipeline 2`), adaptive-chunk (`2–4 MiB`), warm-hedged, multi-proxy/multi-HS Tor downloader (`301 Mbps` on untouched stock 1x Tor, `416 Mbps` on 2x Split-Guard with zero extra guards, `171 Mbps` on 8-HS 6-hop).
- `tools/chunked-tor-transfer.py` - Python zero-dependency work-stealing multi-circuit HTTP/HTTPS range downloader with strict HTTP 206 `Content-Range` validation, `--handshake-gate 4`, slow-circuit rotation, atomic output publish, and SHA-256 verification.
- `patches/whonix-anon-ws-disable-stacked-tor-nofile.patch` - Upstream Whonix patch fixing the 169-connection `EMFILE` crash across the generator and all 11 shipped SOCKS `.service` units (control-port `9051` units untouched).
- `patches/whonix-anon-gw-conntrack-defaults.patch` - Upstream Whonix patch setting `nf_conntrack_buckets=16384`, `nf_conntrack_max=65536`, `nf_conntrack_udp_timeout=120`, and `tcp_max_syn_backlog=4096`.
- `patches/tor-fix-exit-select-cubic-cpu.patch` - Upstream Tor patch fixing `choose_good_exit_server_general()` (`tpo/core/tor#40547`).
- `patches/rclone-socks5-isolate.patch` - Minimal `rclone` patch supporting `__SEQ__`, `__RAND__`, `__RUN__`, and `__POOL_N__` credential placeholders natively in `--sftp-socks-proxy`, `--ftp-socks-proxy`, and `--http-proxy`.
- `docs/root-cause-libevent-getsockopt.md` - Verbatim error traces, kernel/Tor source lines, and cold-boot findings.
- `docs/cpu-and-crypto-overhead.md` - Bare-metal per-VM CPU, Tor thread profiling, onion crypto `ms/MiB`, and circuit-count scaling.
- `docs/privacy-analysis.md` - Classification of upstream-safe Whonix defaults vs opt-in drop-ins vs unsafe settings to avoid.
- `benchmarks/bare-metal-qubes-4.3.2/` - Raw scrubbed JSON captures from every bare-metal run.

## Upstream Bug Reports Submitted

- `Whonix/anon-ws-disable-stacked-tor#12` — https://github.com/Whonix/anon-ws-disable-stacked-tor/issues/12 (Local SOCKS forwarders reset connections after 169 concurrent connections)
- `Whonix/whonix-firewall#24` — https://github.com/Whonix/whonix-firewall/issues/24 (Tor logs `EPERM` when sending delayed DNS replies on Qubes-Whonix due to `sk_uid=0` + `NON_TOR_GATEWAY=""`)
- `Whonix/anon-gw-anonymizer-config#12` — https://github.com/Whonix/anon-gw-anonymizer-config/issues/12 (Qubes `sys-whonix` boots with `nf_conntrack_max=3584` and 30s UDP timeout)
- `rclone/rclone#10855` — https://github.com/rclone/rclone/issues/10855 (`backend/sftp`: multi-thread range downloads read up to 6.85x more bytes than the file size via unbounded `sftpFile.WriteTo`)
- Existing upstream Tor issue: `tpo/core/tor#40547` — https://gitlab.torproject.org/tpo/core/tor/-/issues/40547 (`choose_good_exit_server_general()` cubic CPU spin under concurrent stream bursts)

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

### 2. Patched `rclone` (Keep-Alive Circuit Reuse + Bounded SFTP + Slow-Circuit Eviction)

With `patches/rclone-socks5-isolate.patch` applied to upstream `rclone` (v1.77+), leave HTTP keep-alive **enabled** (do not pass `--disable-http-keep-alives`) so fast Tor circuits stay warm across chunks while `RCLONE_TOR_MIN_KIBS` evicts and replaces slow ones (`207.74 Mbps` HTTP, `44.38 Mbps` Clearnet SFTP, `18.48 Mbps` 6-hop HS-to-HS SFTP):

```bash
GW=$(qubesdb-read /qubes-gateway)

# High-speed HTTP/HTTPS download (warm keep-alive Tor circuits + slow-circuit eviction):
RCLONE_TOR_MIN_KIBS=300 rclone copyto :http:/file.bin ./file.bin \
  --http-url https://example.com \
  --http-proxy "socks5h://u__SEQ__:p__RAND__@${GW}:9050" \
  --disable-http2 \
  --multi-thread-streams 24 --multi-thread-chunk-size 2M

# High-speed SFTP download/upload (bounded ReadAt + instant slow-circuit eviction):
RCLONE_TOR_MIN_KIBS=300 rclone copy remote:path/ ./local/ \
  --sftp-socks-proxy "s__SEQ__:p__RAND__@${GW}:9050" \
  --sftp-ciphers aes128-gcm@openssh.com \
  --sftp-chunk-size 255k --sftp-concurrency 16 \
  --multi-thread-streams 24 --multi-thread-chunk-size 4M --transfers 16
```

Add `--sftp-multithread-upload` for parallel large-file SFTP uploads (or point `--http-proxy` / `--sftp-socks-proxy` at `tor-socks-mux.py --upstream "${GW}:9141,${GW}:9142" --max-concurrent-dials 4` to combine 2x Split-Guard with dial gating on stock Tor).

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

### 4. Work-Stealing Hedged Bulk Downloader (`235–341 Mbps` Clearnet, `141 Mbps` Multi-HS)

```bash
GW=$(qubesdb-read /qubes-gateway)

# Single sys-whonix Tor daemon (up to ~235–275 Mbps):
python3 tools/chunked-tor-transfer.py https://example.com/large.iso \
  -o ./large.iso -w 24 --chunk-mb 2 --handshake-gate 4 --proxy "${GW}:9050"

# 2x Split-Guard (zero extra guards, 1 TCP conn per primary guard -> 341.61 Mbps):
python3 tools/chunked-tor-transfer.py https://example.com/large.iso \
  -o ./large.iso -w 32 --chunk-mb 2 --handshake-gate 4 \
  --proxy "${GW}:9141,${GW}:9142"

# Multi-Backend 6-Hop HS-to-HS (Onionbalance v3 cluster -> 141.38 Mbps):
python3 tools/chunked-tor-transfer.py \
  http://hs1.onion/large.iso http://hs2.onion/large.iso \
  http://hs3.onion/large.iso http://hs4.onion/large.iso \
  -o ./large.iso -w 48 --chunk-mb 2 --handshake-gate 4 \
  --proxy "${GW}:9141,${GW}:9142"
```

Written with AI assistance: configurations, patches, tools, bare-metal benchmarks, and documentation developed and verified on live Qubes OS 4.3.2 hardware.
