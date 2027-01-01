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

For users who intentionally run multi-circuit bulk transfers, configured through Whonix's documented drop-ins (`/usr/local/etc/torrc.d/50_user.conf` persists automatically via `/rw/usrlocal`; `/etc/*.d/50_user.conf` files persist either in the `whonix-gateway` TemplateVM or via `configs/sys-whonix/qubes-bind-dirs.d/50_user.conf`):

| Setting | Mechanism | Privacy & operational trade-offs |
|---|---|---|
| `MaxClientCircuitsPending 512` | `/usr/local/etc/torrc.d/50_user.conf` | Does not change hop count, guards, or exit selection. Kept opt-in rather than default so a misbehaving workstation app cannot flood Tor relays with hundreds of pending circuit builds. |
| `MaxMemInQueues 1536 MB` | `/usr/local/etc/torrc.d/50_user.conf` | Local cell-buffer cap paired with `qvm-prefs sys-whonix memory 2048`. |
| `NumCPUs 4` + `qvm-prefs sys-whonix vcpus 4` | `torrc.d/50_user.conf` + `dom0` | Offloads ntor handshakes onto worker threads without altering circuit selection. |
| Dedicated `SocksPort ...:9149 KeepAliveIsolateSOCKSAuth ExtendedErrors` | `torrc.d/50_user.conf` + `whonix_firewall.d/50_user.conf` | Separates bulk transfer circuits onto their own `SocksPort` away from Tor Browser (`9150`) and default apps (`9050`). Tor isolates different `SocksPort` listeners by default. |
| Pooled `user:pw` credentials (`--mode pool --pool-size N` / `__POOL_N__` with per-run nonce) | Client (`tor-socks-mux.py`, patched `rclone`, `parallel-rsync-tor.sh`) | Keeps unrelated transfer runs isolated from each other via the per-run random nonce while bounding circuit count to at most `N` circuits instead of building one new circuit per file. Note: `N` credentials yield up to `N` isolated circuits, not strictly `N` unique exit IPs (Tor chooses exits independently with bandwidth weighting, so two circuits may randomly select the same exit). Streams within a single transfer to the same server are linkable by that server regardless; the per-run nonce prevents cross-job linkage. Note for `rclone` SFTP: SFTP downloads return SSH connections to the pool after `Open()`, so `--multi-thread-streams` reuses pooled connections opportunistically while concurrent upload handles retain dedicated connections. Avoid FTP with rotating credentials unless the server allows mismatched control/data source IPs. |
| `tcp_rmem`/`tcp_wmem` 16 MiB, `nf_conntrack_tcp_timeout_time_wait=30`, `fq`/`bbr` | `/etc/sysctl.d/50_user.conf` | Applies only to local workstation <-> gateway vif and gateway <-> Entry Guard TCP links (not visible to exit nodes or destinations). Kept opt-in because switching `tcp_congestion_control` from Debian's default `cubic` to `bbr` changes TCP pacing observable by the local ISP and Entry Guard. |
| `HiddenServiceNumIntroductionPoints 10` (HS server side) | Server-side `torrc.d/50_user.conf` | Standard Tor option (3..20) spreading concurrent rendezvous setup load across more introduction relays without altering the 6-hop circuit structure. |

## Tier 3: Unsafe Settings That Must Not Be Used

- **Never reduce hop count** (`HiddenServiceSingleHopMode 1`, `HiddenServiceNonAnonymousMode 1`, custom 1-hop or 2-hop builds): directly compromises Tor anonymity.
- **Never disable Entry Guards** (`UseEntryGuards 0`): exposes clients to rapid guard-compromise and end-to-end correlation attacks.
- **Do not raise `NumEntryGuards` in defaults**: multiplying primary entry guards increases the probability that at least one chosen guard is adversarial over time. All primary benchmarks in this repo keep Tor's default guard selection unchanged.
- **Never use unencrypted `rsync://` or plain HTTP over Clearnet Exit nodes**: exit relays can observe and tamper with plaintext traffic. Use SSH (`aes128-gcm@openssh.com`), SFTP, or HTTPS over clearnet exits; reserve `rsync://` daemon mode strictly for `.onion` v3 hidden services (where Tor v3 provides end-to-end Curve25519 + AES-256-CTR encryption and Ed25519 host authentication between gateways, while workstation <-> gateway traffic crosses only the local Xen vif).
- **Never disable `whonix-firewall` or enable `ip_forward=1`**: breaks Whonix's fail-closed leak protection.
