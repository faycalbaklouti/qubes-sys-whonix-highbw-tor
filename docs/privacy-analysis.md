# Privacy Analysis: Upstream-Safe Whonix Defaults vs User Opt-In Tuning

High-bandwidth Tor configurations must not erode Whonix's anonymity guarantees. This document classifies every tuning knob into three tiers: upstream candidates for Whonix defaults, user opt-in settings via Whonix's documented `.d/50_user.conf` drop-ins, and unsafe settings that must not be used.

## Tier 1: Upstream Candidates for Whonix Defaults

These fix resource-exhaustion bugs on Qubes-Whonix without changing Tor's path length, guard selection, stream isolation, or external traffic fingerprint:

1. **`anon-ws-disable-stacked-tor`: `LimitNOFILE=65536` and `--connections-max=4096` on SOCKS forwarders only** (`patches/whonix-anon-ws-disable-stacked-tor-nofile.patch`)
   - Scoped strictly to SOCKS forwarding units (`9050`, `9150`, `9102`, and SOCKS Unix sockets), leaving Tor control-port forwarders (`9051`, `9151`) at their default limits.
   - Localhost-to-gateway forwarder limit inside `anon-whonix`; prevents `Too many open files` failures at 169 concurrent connections.
   - Note: raising local concurrency allows an unprivileged workstation process to open more concurrent sockets to the gateway, though a workstation process can already connect directly to the gateway IP's `SocksPort` bypassing `systemd-socket-proxyd`.
2. **`anon-gw-anonymizer-config`: `nf_conntrack_buckets=16384`, `nf_conntrack_max=65536`, `nf_conntrack_udp_timeout=120`, `tcp_max_syn_backlog=4096`** (`patches/whonix-anon-gw-conntrack-defaults.patch`)
   - Fixes Qubes's 500 MiB boot-RAM conntrack under-sizing (`3584`) and the 30s UDP conntrack mismatch against Tor's 60s circuit build timeout.
   - Keeps `nf_conntrack_helper=0`, `ip_forward=0`, `rp_filter=1`, `tcp_timestamps=0`, `tcp_tw_reuse=0`, and fail-closed `whonix-firewall` unchanged.
   - Memory cost: ~20 MiB kernel slab at peak, ~128 KiB idle hash table.

## Tier 2: User Opt-In via Whonix `.d/50_user.conf` & Qubes Prefs

For users who intentionally run multi-circuit bulk transfers, configured through Whonix's documented drop-ins (`/usr/local/etc/torrc.d/50_user.conf` persists automatically via `/rw/usrlocal`; `/etc/*.d/50_user.conf` files persist either in the `whonix-gateway` TemplateVM or via `configs/sys-whonix/rc.local` — note `qubes-bind-dirs` runs too late at boot for `sysctl` and `whonix-firewall`):

| Setting | Mechanism | Privacy & operational trade-offs |
|---|---|---|
| `MaxClientCircuitsPending 512` | `/usr/local/etc/torrc.d/50_user.conf` | Does not change hop count, guards, or exit selection. Kept opt-in rather than default so a misbehaving workstation app cannot flood Tor relays with hundreds of pending circuit builds. |
| `MaxMemInQueues 1536 MB` | `/usr/local/etc/torrc.d/50_user.conf` | Local cell-buffer cap paired with `qvm-prefs sys-whonix memory 2048`. |
| `KISTSchedRunInterval 1` | `/usr/local/etc/torrc.d/50_user.conf` | Lowers local client KIST flush timer from the 10 ms fallback (when `KISTSchedRunIntervalClient` is unset in consensus) to 1 ms. Zero change to hop count, guards, or path selection. |
| `NumCPUs 4` + `qvm-prefs sys-whonix vcpus 4` | `torrc.d/50_user.conf` + `dom0` | Bare-metal profiling showed Tor client worker threads remain idle (`0.0s` CPU), but 4 vCPUs move Linux softirq, `nftables`, and Xen `xen-netfront`/`xen-netback` work off core 0 so Tor's main thread runs uncontended. |
| Dedicated `SocksPort ...:9149 KeepAliveIsolateSOCKSAuth ExtendedErrors` | `torrc.d/50_user.conf` + `whonix_firewall.d/50_user.conf` | Separates bulk transfer circuits onto their own `SocksPort` away from Tor Browser (`9150`) and default apps (`9050`). Tor isolates different `SocksPort` listeners by default. For one-shot rotating credentials, prefer `:9050` (standard `IsolateSOCKSAuth`) so finished circuits close cleanly rather than staying alive. |
| **2x Split-Guard (`configs/sys-whonix/multi-instance-tor.sh`)** | 2 Tor daemons pinned 1-to-1 to your 2 existing Primary Guards (`guard-n-primary-guards-to-use=2`) | **Zero extra Entry Guards** compared to stock Tor/Whonix. Keeps each Guard at 1 TCP connection (below consensus `DoSCircuitCreationMinConnections=2`), uses 2 CPU cores, and utilizes both Primary Guard uplinks simultaneously. |
| **Multi-Backend 6-Hop HS Cluster (Onionbalance v3 model)** | Multiple independent 6-hop v3 Onion Service backends + `HiddenServiceNumIntroductionPoints 10-16` | Keeps full 6-hop end-to-end onion privacy and zero extra client guards while scaling server-side guard bandwidth and CPU horizontally. |
| Pooled `user:pw` credentials (`--mode pool --pool-size N` / `__POOL_N__` with per-run nonce) & dial gating (`--max-concurrent-dials 4`) | Client (`tor-socks-mux.py`, patched `rclone`, `parallel-rsync-tor.sh`, `chunked-tor-transfer.py`) | Keeps unrelated transfer runs isolated via the per-run random nonce while bounding circuit count to at most `N` circuits. `N` credentials yield up to `N` isolated circuits (Tor picks exits independently by bandwidth weight, so two circuits may share an exit). Streams within a single transfer to the same server are linkable by that server regardless; the per-run nonce prevents cross-job linkage. Patched `rclone` (`patches/rclone-socks5-isolate.patch`) preserves warm fast keep-alive HTTP circuits, holds dedicated SSH connections per SFTP stream, bounds SFTP range reads to `[offset, offset+limit)`, and discards slow circuits immediately when `RCLONE_TOR_MIN_KIBS` evicts them. Avoid FTP with rotating credentials unless the server permits mismatched control/data source IPs. |
| `tcp_rmem`/`tcp_wmem` 16 MiB, `nf_conntrack_tcp_timeout_time_wait=30`, `fq`/`bbr` | `/etc/sysctl.d/50_user.conf` | Applies only to local workstation <-> gateway vif and gateway <-> Entry Guard TCP links (not visible to exit nodes or destinations). Kept opt-in because switching `tcp_congestion_control` from Debian's default `cubic` to `bbr` changes TCP pacing observable by the local ISP and Entry Guard. |

## Tier 3: Explicit Trade-Offs & Unsafe Settings That Must Not Be Used

- **Opt-in Guard-Count Scaling (`4x–16x` Split-Guard, NOT recommended for anonymity-critical workloads):** Even though every circuit remains a standard 3-hop path (`Guard -> Middle -> Exit`), adding distinct Entry Guards beyond Tor's default 2 primary guards raises guard-compromise probability from `1-(1-f)^2` to `1-(1-f)^k` for an adversary controlling guard fraction `f` (~2x exposure at `4` guards, ~8x at `16` guards), and touching more guards/exits concurrently increases end-to-end correlation odds (on top of the traffic-volume signature of transferring tens of GiB at multi-Gbps). Our `multi-instance-tor.sh` defaults strictly to **2 Split-Guard daemons** (matching Tor's existing 2 primary guards with zero extra guards). Higher guard counts (`4x` reached `601 Mbps`, `12x` reached `1.21 Gbps`, `16x` sustained `2.62 Gbps` over 50 GiB) are documented only as explicit multi-guard research ceilings and are never enabled by default.
- **Never reduce hop count** (`HiddenServiceSingleHopMode 1`, `HiddenServiceNonAnonymousMode 1`, custom 1-hop or 2-hop builds): directly compromises Tor anonymity.
- **Never disable Entry Guards** (`UseEntryGuards 0`): exposes clients to rapid guard-compromise and end-to-end correlation attacks.
- **Never use unencrypted `rsync://` or plain HTTP over Clearnet Exit nodes**: exit relays can observe and tamper with plaintext traffic. Use SSH (`aes128-gcm@openssh.com`), SFTP, or HTTPS over clearnet exits; reserve `rsync://` daemon mode strictly for `.onion` v3 hidden services (where Tor v3 provides end-to-end Curve25519 + AES-256-CTR encryption and Ed25519 host authentication between gateways, while workstation <-> gateway traffic crosses only the local Xen vif).
- **Never disable `whonix-firewall` or enable `ip_forward=1`**: breaks Whonix's fail-closed leak protection.
