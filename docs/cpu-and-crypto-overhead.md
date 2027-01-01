# CPU, Onion Crypto, and Multi-Circuit Overhead on Bare-Metal Qubes OS 4.3.2

All measurements below were captured on bare-metal Qubes OS 4.3.2 (`Xen 4.19.5`, `kernel 6.18.51-1.qubes.fc41.x86_64`, KSM off `/sys/kernel/mm/ksm/run = 0`) running on an Intel Xeon E-2274G @ 4.00 GHz (4 physical cores with `smt=off`, AES-NI + AVX2 + PCLMULQDQ, 32 GiB ECC RAM, 10GbE Intel X550, 960 GB Samsung PM983 NVMe).

Per-VM hypervisor CPU time was sampled via `xl list` in `dom0`, and Tor thread-level CPU time was sampled from `/proc/<pid>/task/*/stat` inside `sys-whonix`. Raw JSON captures are in [`benchmarks/bare-metal-qubes-4.3.2/`](../benchmarks/bare-metal-qubes-4.3.2/).

## 1. Tor Client Threading: Why 1 Core Does All Client Work

Setting `qvm-prefs sys-whonix vcpus 4` and `NumCPUs 4` causes Tor `0.4.9.11` to spawn 4 worker threads (`Threads: 5` total in `/proc/<pid>/status`), yet every single bare-metal client benchmark recorded **`0.0s` CPU on all 4 worker threads**:

```text
    PID     TID %CPU STAT WCHAN                    COMMAND
   2545    2545 99.9 Rsl  -                        tor
   2545    2547  0.0 Ssl  futex_do_wait            tor
   2545    2548  0.0 Ssl  futex_do_wait            tor
   2545    2549  0.0 Ssl  futex_do_wait            tor
   2545    2550  0.0 Ssl  futex_do_wait            tor
```

In Tor's C daemon, `cpuworker` threads only offload server/relay-side `CREATE2` onion-skin processing (and HS PoW solving). On a client gateway like `sys-whonix`, **all** client cell encryption/decryption (3-layer AES-128-CTR + SHA-1 for clearnet exits; 4-layer AES-CTR + SHA3-256 for v3 onion services), TLS 1.3 to Entry Guards, client-side circuit path selection, and `libevent` epoll I/O execute on the single main thread.

Giving `sys-whonix` 4 vCPUs still helps: it separates the Linux kernel `ksoftirqd` / `nftables` / Xen `xen-netfront` / `xen-netback` packet processing onto cores 1-3 so core 0 remains dedicated to Tor's main thread.

## 2. Per-MiB Onion Crypto & VM CPU Breakdown (Bare Metal)

Direct clearnet baseline (`sys-firewall` -> same-region 10GbE HTTP server, 128 MiB): **`262.3 MiB/s` (`2.20 Gbps`)** in `0.488s` (`sys-firewall`: `0.5s`, `sys-net`: `0.6s`, `Domain-0`: `0.6s`).

### Steady-state bulk transfer CPU cost across Qubes layers

| Workload (bare metal, 128-256 MiB) | Sustained Rate | `tor_main` CPU | `tor_main` ms/MiB | `sys-whonix` softirq | `sys-whonix` `xl` CPU | `anon-whonix` `xl` CPU | `sys-firewall` + `sys-net` `xl` CPU |
|---|---:|---:|---:|---:|---:|---:|---:|
| Direct Clearnet HTTP (128 MiB, no Tor) | `2.20 Gbps` | `0.0s` | `0.0` | `0.0s` | `0.2s` | `0.0s` | `1.1s` |
| Clearnet Tor, `w=4` (`Conflux=auto`, 128 MiB) | `84.32 Mbps` | `3.76s` (`27.8%` of 1 core) | `29.4` | `1.67s` | `9.9s` | `5.9s` | `8.5s` |
| Clearnet Tor, `w=16` (`Conflux=auto`, 128 MiB) | `137.25 Mbps` | `2.38s` (`24.7%` of 1 core) | `18.6` | `1.26s` | `6.7s` | `4.5s` | `5.0s` |
| Clearnet Tor, `w=16` (`Conflux=0`, 128 MiB) | `275.49 Mbps` (steady) | `~3.8s` (xfer) | `~29` | `0.90s` | - | `2.8s` | `3.4s` |
| Clearnet Stock Tor `:9050` + `gate=4`, `w=100` (256 MiB) | **`234.79 Mbps`** | `13.31s` (`48%` of 1 core) | `52.0` | - | `20.0s` | `8.4s` | `6.6s` |
| Clearnet Patched Tor (`Conflux=0`), `w=100` (128 MiB) | `145.57 Mbps` | `6.56s` (`51.0%` of 1 core) | `51.3` | `2.10s` | `12.1s` | `7.5s` | `3.8s` |
| HS-to-HS 6-hop v3 Onion, `w=8` (128 MiB) | `32.17 Mbps` | `10.28s` (`30.1%` of 1 core) | `80.3` | `4.04s` | `24.5s` | `13.4s` | `19.4s` |
| HS-to-HS 6-hop v3 Onion, `4x` Stock Tor `gate=4`, `w=32` (128 MiB) | **`43.94 Mbps`** | `13.22s` (`22%` total across 4) | `103.3` | - | `21.4s` | `11.0s` | `11.7s` |
| Stock Tor `0.4.9.11` BUG (`w=100`, no gate, 128 MiB) | `16.92 Mbps` (`149` retries) | **`59.40s` (`92.7%` of 1 core)** | **`464.1` (14x bloat)** | `2.39s` | `66.0s` | `6.9s` | `4.4s` |

### Key Takeaways on CPU & Throughput Ceilings

1. **Onion crypto itself is fast on AES-NI hardware:**
   - **Clearnet 3-hop:** ~`25–52 ms/MiB` on a 4.0 GHz Intel Xeon core. One core can sustain roughly **19–40 MiB/s (~160–330 Mbps)** of Tor cell sealing/unsealing + TLS 1.3 + `libevent` I/O before saturating 100% CPU.
   - **HS-to-HS 6-hop v3 Onion:** ~`80–135 ms/MiB` (~2.5x clearnet CPU per MiB) due to the additional end-to-end onion encryption layer (AES-256-CTR + SHA3-256 digest per 509-byte cell).
2. **Where the ~235–275 Mbps single-guard ceiling actually sits:**
   - In `WORKAROUND A` (`1x` unmodified stock Tor `:9050` with `handshake_gate=4`, `w=100` circuits, 85 unique exits), 256 MiB streamed at **`234.79 Mbps` (`27.99 MiB/s`)** using only **`48%` of 1 CPU core**.
   - Running `4x` Tor instances pinned to the **exact same 2 Entry Guards** (`PEAK D2`, 512 MiB) plateaued at **`228.38 Mbps` (`27.23 MiB/s`)** using `0.88` cores total.
   - That confirms the observed ~230–275 Mbps ceiling is the **Entry Guard's available uplink bandwidth**, not CPU saturation on a modern 4 GHz AES-NI core — *once* the `choose_good_exit_server_general()` CPU spin (`tpo/core/tor#40547`) is avoided.
3. **Why `sys-whonix` looked CPU-pegged at 100% on 1 core:**
   - It was **not** AES/TLS data encryption. It was `choose_good_exit_server_general()` (`tpo/core/tor#40547`) burning 92.7–99.9% of 1 core during circuit launches (`464 ms/MiB` instead of `25–52 ms/MiB`, or `100s` @ `99.7%` CPU moving `0` bytes!).

## 3. Workstation & Protocol CPU Savings Measured on Bare Metal

### A. Bypassing `anon-ws-disable-stacked-tor` (`systemd-socket-proxyd`)

Comparing `rclone-tor-iso` HTTP 128 MiB download (`w=16`, SHA-256 verified) routed via `127.0.0.1:9050` (`systemd-socket-proxyd`) vs directly to `$(qubesdb-read /qubes-gateway):9149`:

| Client proxy path | `anon-whonix` `xl` CPU | `sys-whonix` `xl` CPU | Throughput |
|---|---:|---:|---:|
| `127.0.0.1:9050` (`systemd-socket-proxyd`) | `22.7s` | `26.1s` | `22.38 Mbps` |
| Direct `$(qubesdb-read /qubes-gateway):9149` | **`10.4s` (-54% CPU)** | `21.6s` | `31.45 Mbps` |

Connecting directly to the Qubes gateway IP cuts workstation CPU time in half by eliminating the extra userspace splice proxy and avoids the 169-connection `EMFILE` crash.

### B. HS-to-HS: `rsync://` Daemon (Tor v3 E2EE) vs `rsync` over SSH (`aes128-gcm`)

Transferring 64 x 1 MiB incompressible files (`64 MiB` total) over a live 6-hop `.onion` v3 hidden service (`parallel-rsync-tor.sh`):

| HS-to-HS `rsync` mode | Wall time | Throughput | `anon-whonix` `xl` CPU | `sys-whonix` `xl` CPU |
|---|---:|---:|---:|---:|
| SSH (`aes128-gcm`), `-j 1` baseline | `88.66s` | `6.06 Mbps` | `21.2s` | `23.6s` |
| SSH (`aes128-gcm`), `-j 16` | `136.94s` (slow-circuit straggler) | `3.92 Mbps` | `18.4s` | `16.9s` |
| `rsync://` daemon (Tor v3 E2EE only), `-j 16` | **`24.09s`** | **`22.28 Mbps` (3.7x faster)** | **`11.0s` (-48% CPU)** | **`10.9s` (-54% CPU)** |

For `.onion` HS-to-HS transfers, Tor v3 already authenticates the server via its Ed25519 `.onion` key and encrypts traffic end-to-end (Curve25519 + AES-256-CTR) between gateways. Skipping the redundant SSH encryption layer cuts both workstation and gateway CPU roughly in half. Never use `rsync://` daemon mode over clearnet exit nodes.

## 4. How Many Circuits Are Actually Needed?

You do **not** need 100 streams to get clearnet-class bulk throughput over Tor:

- **Clearnet Exit:** **`8–24` isolated circuits** with small work-stealing chunks (2–4 MiB) and stall eviction already deliver **84–137 Mbps** (`Conflux=auto`) and up to **275 Mbps** (`Conflux=0`) on a single stock `sys-whonix` Tor instance without triggering `tpo/core/tor#40547` or overloading volunteer relays.
- **If an application insists on `64–100` concurrent streams:** keep `handshake_gate=4` (via `tor-socks-mux.py --max-concurrent-dials 4`) so unmodified stock Tor never holds more than 4 streams in `AP_CONN_STATE_CIRCUIT_WAIT` simultaneously (`234.79 Mbps` sustained across 100 streams / 85 unique exits on unmodified Tor `0.4.9.11`), or apply `patches/tor-fix-exit-select-cubic-cpu.patch`.
- **HS-to-HS (6-hop v3 Onion):** **`16–32` isolated circuits** paired with server-side `HiddenServiceNumIntroductionPoints 10` achieved **32–44 Mbps** (5.4x–7.4x faster than a single 6-hop circuit at `5.9–6.4 Mbps`).
- **Why single-stream Tor cannot match this today:** Tor's per-circuit Vegas congestion control and relay EWMA/KIST fair queuing intentionally cap any individual circuit, and Conflux currently uses only 2 legs (and does not support onion services). Reaching 100+ Mbps on a *single* stream without app-level stream splitting will require upstream multi-leg Conflux (`>2` legs), HS Conflux support, and multi-threaded Tor clients (such as Arti).

## 5. Breaking Past Single-Guard & Single-HS Ceilings (`341–441 Mbps` Clearnet, `141 Mbps` 6-Hop HS-to-HS)

Inspecting the live Tor consensus revealed why naive multi-instance Tor (`4x` daemons all pointed at the same Guard) stalled at `228 Mbps` and dropped `45/100` circuits in `PEAK D2`:

```text
DoSCircuitCreationEnabled=1
DoSCircuitCreationMinConnections=2
DoSCircuitCreationBurst=60
DoSCircuitCreationRate=2
guard-n-primary-guards-to-use=2
KISTSchedRunInterval=3          (KISTSchedRunIntervalClient unset -> clients default to 10 ms)
```

1. **Split-Guard 1-per-Primary-Guard (`2x` daemons, ZERO extra guards):** Pinning Daemon 0 strictly to Primary Guard #1 (Core 0) and Daemon 1 strictly to Primary Guard #2 (Core 1) keeps each Guard at **1 TCP connection** (`< DoSCircuitCreationMinConnections=2`), completely avoids the 2 circ/s Guard DoS limiter, uses 2 CPU cores, and utilizes both Primary Guards that stock Tor already uses (`guard-n-primary-guards-to-use=2`). Paired with `KISTSchedRunInterval 1` and active slow-circuit eviction + speculative tail hedging (`tools/chunked-tor-transfer.py`), 256 MiB end-to-end throughput jumped from `222.71 Mbps` to **`341.61 Mbps` (`40.72 MiB/s`, 49.0% of direct 696.9 Mbps clearnet speed, `0` retries)**.
2. **Opt-in Multi-Guard scaling (`4x` Split-Guard):** Expanding to 4 distinct Guards across 4 cores reached **`440.69 Mbps` (`52.53 MiB/s`, 63.2% of direct clearnet, `4.87s` for 256 MiB, `0` retries)**, while 8 Guards saw diminishing returns (`395.73 Mbps`). Note the explicit privacy trade-off: raising distinct Entry Guards from `2` to `4` increases guard-compromise probability from `1-(1-f)^2` to `1-(1-f)^4` (kept strictly opt-in, never recommended as a default).
3. **Horizontal 6-Hop HS Scaling (Onionbalance v3 model):** Because a single v3 Onion Service is capped by 1 server-side Tor process and 1 server-side Guard (`30.67–43.94 Mbps`), striping across **4 independent 6-hop v3 HS backends** behind a 2x Split-Guard client (zero extra client guards!) jumped 256 MiB HS-to-HS throughput to **`141.38 Mbps` (`16.85 MiB/s`, `15.19s`, `0` retries)** — **24x faster** than a single 6-hop circuit (`5.94 Mbps`).
4. **Fixing `rclone` HTTP (`31.45 -> 207.74 Mbps`, 6.6x) and SFTP (`14.72 -> 44.38 Mbps` Clearnet, `5.36 -> 18.48 Mbps` HS-to-HS):** Three `rclone` internals previously bottlenecked multi-circuit Tor transfers and are fixed in [`patches/rclone-socks5-isolate.patch`](../patches/rclone-socks5-isolate.patch):
   - **HTTP keep-alive poisoning (`fs/fshttp/http.go`):** Expanding `__SEQ__`/`__RAND__` inside `t.Proxy(req)` gave every request a different `connectMethodKey`, forcing a brand-new Tor circuit + Vegas slow-start on every 2 MiB chunk. Moving SOCKS5 template expansion into `t.DialContext` (only when a new TCP socket is dialed) and scaling `MaxIdleConnsPerHost` with `MultiThreadStreams` lets fast warm Tor circuits stay alive across chunks while `RCLONE_TOR_MIN_KIBS=300` closes and replaces slow circuits (**`207.74 Mbps`** on 256 MiB!).
   - **SFTP 8x read-ahead over-read (`backend/sftp/sftp.go`):** `Object.Open()` previously called unbounded `sftpFile.WriteTo()`, which did an extra `fstat` RTT and blasted `Concurrency * ChunkSize` (up to `16 MiB`!) of `SSH_FXP_READ` packets past every `2-4 MiB` chunk boundary before `LimitedReadCloser` discarded the excess. Replacing it with bounded pipelined `sftpFile.ReadAt` strictly inside `[offset, offset+limit)` eliminated the wasted Tor traffic.
   - **SFTP connection pooling & slow-circuit recycling (`backend/sftp/sftp.go`):** `Object.Open()` returned SSH connections to the pool immediately (piling streams onto 1-2 circuits), and `putSftpConnection()` ran `Getwd()` and recycled evicted slow circuits back into the pool. Holding dedicated connections per stream and immediately tearing down `heldConn` on `ctx` cancellation lifted Clearnet SFTP to **`44.38 Mbps`** (3.0x) and 6-hop HS-to-HS SFTP to **`18.48 Mbps`** (3.45x). Raw data: [`benchmarks/speed-breakthrough-lab/results.json`](../benchmarks/speed-breakthrough-lab/results.json).
