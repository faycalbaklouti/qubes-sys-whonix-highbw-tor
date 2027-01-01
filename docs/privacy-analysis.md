# Privacy Analysis: Upstream-Safe Whonix Defaults vs User Opt-In Tuning

High-bandwidth Tor configurations must not erode Whonix's anonymity guarantees. This document classifies every tuning knob into three tiers: safe to upstream as Whonix defaults, safe for user opt-in via Whonix's `.d/50_user.conf` drop-ins, and unsafe settings that must NOT be used.

## Tier 1: Safe to Upstream to Whonix by Default (Zero Privacy Impact)

These fix real resource-exhaustion bugs on Qubes-Whonix without changing Tor's path selection, guard selection, stream isolation, or network fingerprint:

1. **`anon-ws-disable-stacked-tor`: `LimitNOFILE=65536` and `--connections-max=4096`** (`patches/whonix-anon-ws-disable-stacked-tor-nofile.patch`)
   - Localhost-to-gateway forwarder limit inside `anon-whonix`.
   - Invisible to the Tor network and remote destinations; prevents `Too many open files` crashes at 169 connections.
2. **`anon-gw-anonymizer-config`: `options nf_conntrack hashsize=16384` + `nf_conntrack_max=65536` + `nf_conntrack_udp_timeout=120` + `tcp_max_syn_backlog=4096`** (`patches/whonix-anon-gw-conntrack-defaults.patch`)
   - Fixes Qubes's 500 MiB boot-RAM conntrack under-sizing (`3584`) and the 30s UDP conntrack mismatch against Tor's 60s circuit timeout.
   - Memory cost: ~20 MiB kernel slab at peak, ~128 KiB idle hash table.
   - Keeps `nf_conntrack_helper=0`, `ip_forward=0`, `rp_filter=1`, `tcp_timestamps=0`, `tcp_tw_reuse=0`, and fail-closed `whonix-firewall` completely unchanged.

## Tier 2: Safe User Opt-In via Whonix `.d/50_user.conf` & Qubes Prefs

Appropriate for users who intentionally run multi-circuit bulk transfers, configured through Whonix's documented drop-ins without modifying packaged files:

| Setting | Mechanism | Privacy assessment |
|---|---|---|
| `MaxClientCircuitsPending 512` | `/usr/local/etc/torrc.d/50_user.conf` | Does not change hop count, guards, or exit selection. Keep as opt-in rather than default so a misbehaving workstation app cannot inadvertently flood Tor relays with hundreds of pending circuit builds. |
| `MaxMemInQueues 1536 MB` | `/usr/local/etc/torrc.d/50_user.conf` | Local cell-buffer cap only; pairs with `qvm-prefs sys-whonix memory 2048`. |
| `NumCPUs 4` + `qvm-prefs sys-whonix vcpus 4` | `torrc.d/50_user.conf` + `dom0` | Offloads ntor handshakes onto worker threads; zero network-visible anonymity weakening. |
| Dedicated `SocksPort ...:9149 KeepAliveIsolateSOCKSAuth ExtendedErrors` | `torrc.d/50_user.conf` + `whonix_firewall.d/50_user.conf` | **Improves** isolation relative to reusing `:9050` or Tor Browser's `:9150`, because Tor isolates different `SocksPort` listeners by default. |
| Pooled `user:pw` credentials (`--mode pool --pool-size N` with per-run nonce) | Client (`tor-socks-mux.py` / patched `rclone` / `parallel-rsync-tor.sh`) | Keeps every transfer job isolated from other jobs and apps (unique per-run nonce) while limiting circuit count to `N` concurrent circuits instead of building one new circuit per file. Note: all `N` circuits within a single multi-stream transfer to the same server are naturally linkable by that server (it sees the same file/session); per-run nonce ensures unrelated transfers do not share those circuits. |
| `tcp_rmem` / `tcp_wmem` 16 MiB + `fq` / `bbr` | `/etc/sysctl.d/50_user.conf` | Affects only the local workstation <-> gateway vif and gateway <-> Entry Guard TCP link (never visible to exit nodes or destinations). Keep opt-in because switching `tcp_congestion_control` from Debian's default `cubic` to `bbr` is observable by a local ISP/Entry Guard as a TCP pacing difference. |
| `HiddenServiceNumIntroductionPoints 10` (HS server side) | Server-side `torrc.d/50_user.conf` | Standard Tor option (valid 3..20) that spreads client rendezvous setup load across more introduction relays without changing the 6-hop circuit structure. |

## Tier 3: Unsafe Settings That MUST NOT Be Used

- **Never reduce hop count** (`HiddenServiceSingleHopMode 1`, `HiddenServiceNonAnonymousMode 1`, custom 1-hop or 2-hop builds): directly destroys Tor anonymity.
- **Never disable Entry Guards** (`UseEntryGuards 0`): exposes clients to rapid guard-compromise / end-to-end correlation attacks.
- **Do not raise `NumEntryGuards` in Whonix defaults**: multiplying primary entry guards linearly increases the probability that at least one chosen guard is adversarial over time. All primary benchmarks in this repo keep Tor's default guard selection unchanged.
- **Never use unencrypted `rsync://` or plain HTTP over Clearnet Exit nodes**: exit relays can observe and modify plaintext traffic. Use SSH (`aes128-gcm@openssh.com`) / SFTP / HTTPS for clearnet exits; reserve `rsync://` daemon mode strictly for `.onion` v3 hidden services (where Tor v3 provides end-to-end Curve25519 + AES-256-CTR encryption and Ed25519 host authentication between gateways, while local workstation <-> gateway traffic crosses only the local Xen vif).
- **Never disable `whonix-firewall` or enable `ip_forward=1`**: breaks Whonix's fail-closed leak prevention.
