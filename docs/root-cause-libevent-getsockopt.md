# Root-Cause Analysis: `libevent` `Operation not permitted`, `getsockopt()` `No such file or directory`, FD Exhaustion, and Tor 100% CPU Lockup

All observations below were captured live on Qubes OS 4.3.2 (`kernel 6.18.51-1.qubes.fc41.x86_64`, `xen-hypervisor 4.19.5`) running stock `whonix-gateway-18` (`sys-whonix`, `Tor 0.4.9.11`, `libevent 2.1.12-stable`) and `whonix-workstation-18` (`anon-whonix`), verified on both KVM and bare-metal Intel Xeon E-2274G (KSM=0).

## 1. Stock `sys-whonix` Defaults Observed at Boot

Running unmodified `sys-whonix` (`qvm-prefs`: `memory=500`, `maxmem=4000`, `vcpus=2`):

```text
net.netfilter.nf_conntrack_buckets               = 3584
net.netfilter.nf_conntrack_max                   = 3584
net.netfilter.nf_conntrack_udp_timeout           = 30
net.netfilter.nf_conntrack_tcp_timeout_time_wait = 120
net.netfilter.nf_conntrack_tcp_timeout_close     = 10
net.ipv4.tcp_max_syn_backlog                     = 128
net.ipv4.tcp_timestamps                          = 0
net.ipv4.tcp_tw_reuse                            = 0
MaxClientCircuitsPending                         = 32
ConnLimit                                        = 1000
Tor RLIMIT_NOFILE (tor@default.service)          = 65536 / 65536 (181 open FDs idle)
```

Two interactions specific to Qubes OS and Kicksecure amplify these defaults:

1. Linux computes `nf_conntrack_buckets` and `nf_conntrack_max` from RAM visible when `nf_conntrack` loads at boot (`500 MiB` -> `3584`). Even after Xen balloons `sys-whonix` up to `3924 MiB`, `nf_conntrack_max` stays stuck at `3584`.
2. Kicksecure `security-misc` disables TCP timestamps and `TIME_WAIT` reuse (`tcp_timestamps=0`, `tcp_tw_reuse=0`), so closed TCP connections retain conntrack entries for `120s`.

## 2. Root Cause of 100% 1-Core Tor CPU Lockup (`tpo/core/tor#40547`)

Under concurrent `user:pw` stream bursts (`w=32` with Conflux, or `w=48..100` without Conflux), bare-metal `sys-whonix` froze completely for `57–103s` moving `0` bytes while `tor`'s single main thread sat at `99.6–99.9%` userspace CPU (`%Cpu(s): 24.7 us, 0.0 sy`, all 4 worker threads at `0.0%` in `futex_do_wait`).

Enabling `LogTimeGranularity 1` + `Log debug` on bare-metal `sys-whonix` pinpointed the exact stall to `choose_good_exit_server_general()` (`tor/src/core/or/circuitbuild.c:1773-1812`):

```text
GAP 0.063s: new_route_len() -> choose_good_exit_server_general(): 1/1 pending connections
GAP 0.120s: new_route_len() -> choose_good_exit_server_general(): 2/2 pending connections
GAP 0.233s: new_route_len() -> choose_good_exit_server_general(): 4/4 pending connections
GAP 0.294s: new_route_len() -> choose_good_exit_server_general(): 5/5 pending connections
GAP 0.701s: new_route_len() -> choose_good_exit_server_general(): 12/12 pending connections
GAP 1.387s: new_route_len() -> choose_good_exit_server_general(): 24/24 pending connections
```

Inside the loop over all ~10,153 relays (`the_nodes`), Tor calls `ap_stream_wants_exit_attention(conn)` -> `circuit_stream_is_being_handled()` (which scans the entire `global_origin_circuit_list`) for every pending connection on every candidate exit relay, even though `ap_stream_wants_exit_attention(conn)` does not depend on `node`. Complexity per circuit launch is `O(N_exits * K_pending * N_circuits)`. This is upstream issue [`tpo/core/tor#40547`](https://gitlab.torproject.org/tpo/core/tor/-/issues/40547) (opened January 2022, still open in Tor `0.4.9.11` and `main`).

While Tor's main thread is frozen inside `choose_good_exit_server_general()`:
- Pending circuit builds time out locally -> Tor logs `Guard ... is failing more circuits than usual` and resets CBT to `60000ms` (`Your network connection speed appears to have changed`).
- Pending streams fail after 3 attempts (`Have tried resolving or connecting to address '[scrubbed]' at 3 different places. Giving up.`).
- `TransPort :9040` sockets wait unaccepted past `nf_conntrack_tcp_timeout_close` (`10s`), triggering `getsockopt() failed: No such file or directory`.
- `DNSPort :5300` UDP replies arrive after `nf_conntrack_udp_timeout`, triggering `libevent` `Operation not permitted (1)`.

### Proven fixes

- **Without changing `/usr/bin/tor`:** Gate only concurrent upstream `SOCKS5 CONNECT` dials to `4` at a time (`tor-socks-mux.py --max-concurrent-dials 4` or `chunked-tor-transfer.py --handshake-gate 4`) while letting all 100 established streams transfer simultaneously. Once a stream leaves `AP_CONN_STATE_CIRCUIT_WAIT`, `ap_stream_wants_exit_attention()` skips it. On bare-metal unmodified Tor `0.4.9.11`, this delivered **`234.79 Mbps`** across `100/100` concurrent circuits (`85` exits, `0` retries, `48%` of 1 core).
- **Upstream Tor C patch:** [`patches/tor-fix-exit-select-cubic-cpu.patch`](../patches/tor-fix-exit-select-cubic-cpu.patch) hoists `ap_stream_wants_exit_attention()` out of the relay loop and deduplicates identical `(command, addr, port, ipv4/ipv6)` targets. On bare metal, `w=32` dropped from `100.0s @ 99.7% CPU (0 Mbps)` to `1.99s warm / 93.21 Mbps (26% CPU)`, and `w=100` (`Conflux=0`) built all 100 circuits in `4.96s` with `0` retries and `145.57 Mbps` steady throughput.

## 3. Exact Error #1: `Warning from libevent: Error Operation not permitted (1) while writing response to port; dropping`

This warning comes from `libevent`'s `evdns` UDP server (`evdns_server_port_send_reply` in `libevent-2.1.so`), used by Tor's `DNSPort` (`:5300`), when `sendto()` fails with `EPERM (1)`.

Three distinct triggers were reproduced live on Qubes-Whonix `sys-whonix`:

1. **Conntrack exhaustion (`3584/3584`):** Rapid stream churn fills `nf_conntrack` (`dmesg`: `nf_conntrack: table full, dropping packet`). Outgoing `DNSPort` UDP replies whose conntrack entry could not be created/evicted hit `whonix-firewall`'s `output` rule `ct state invalid counter reject` -> `EPERM (1)`.
2. **UDP conntrack timeout expiry (`30s` default) + Qubes `NON_TOR_GATEWAY=""` + Tor `DNSPort` `sk_uid = 0` (`root`) bug:**
   Even when `nf_conntrack` has ample headroom (`1021/65536`, `ct state invalid` delta `0`), `tor@default.service` starts `/usr/bin/tor` as `root`, and `tor/src/app/config/config.c:1952-1957` opens listeners (`options_start_listener_transaction()`) *before* dropping privileges (`options_switch_id()` to `debian-tor`). Linux permanently stamps `sk->sk_uid = 0` (`root`) on the `DNSPort :5300` UDP socket (`/proc/net/udp` confirms `uid = 0` while the Tor process runs as `debian-tor`, and `ss -lunpe` suppresses `uid:` when `uid == 0`).
   On VirtualBox/KVM Whonix, `NON_TOR_GATEWAY` includes `10.152.152.0/24`, which masks this. On Qubes-Whonix (`whonix-gateway-firewall:105-108`), `NON_TOR_GATEWAY=""`. Therefore, whenever a `DNSPort` reply leaves after its UDP conntrack entry has expired (default `30s`, or even `120s` during 3x60s `Giving up` retries), it enters `inet filter output` as `ct state new`, misses `ct state established`, misses `meta skuid <debian-tor>` (because `sk_uid == 0`), and hits the final catch-all `counter reject` (`EPERM (1)`).
3. **Client-side cause:** Transparent UDP DNS (`:53 -> :5300`) under heavy bursts (especially with `MaxClientCircuitsPending > 32` on unmodified Tor `0.4.9.11`, which triggers `#40547` stalls and 3x60s `Giving up` retries). Traffic using explicit `socks5h://` resolves hostnames inside SOCKS5 and never hits `DNSPort :5300`.

Setting `nf_conntrack_buckets = 16384`, `nf_conntrack_max = 65536`, `nf_conntrack_udp_timeout = 180` (covering Tor's full 3x60s retry window), keeping `MaxClientCircuitsPending = 32` on unmodified Tor `0.4.9.11` (unless all clients gate dials to `<= 4`), and using `socks5h://` resolves these triggers cleanly.

## 4. Exact Error #2: `getsockopt() failed: No such file or directory` / `Fetching original destination failed. Closing.`

From `tor/src/core/or/connection_edge.c:2658` (`connection_ap_get_original_destination()`), where `TransPort :9040` calls `getsockopt(s, SOL_IP, SO_ORIGINAL_DST, ...)` to query `nf_conntrack` (`getorigdst()`).

When a transparent TCP connection's conntrack entry is evicted under `nf_conntrack` exhaustion (`3584`) or expires after `nf_conntrack_tcp_timeout_close = 10s` while Tor's main thread is stalled before `accept()` (reproduced live by stalling Tor >10s on a client-aborted redirected connection), `getorigdst()` returns `-ENOENT`:

```text
[warn] getsockopt() failed: No such file or directory
[warn] Fetching original destination failed. Closing.
```

Raising `nf_conntrack_max = 65536` and `nf_conntrack_tcp_timeout_close = 60`, eliminating the Tor CPU stall, and using explicit SOCKS5h (`:9050` / `:9149` / `:9150`) instead of `TransPort` eliminates this error.

## 5. Workstation FD Exhaustion at 169 Connections (`anon-ws-disable-stacked-tor`)

On stock `anon-whonix`, `anon-ws-disable-stacked-tor`'s `systemd-socket-proxyd` units run with soft `RLIMIT_NOFILE = 1024` and default `--connections-max=256`. Because each proxied connection uses 6 FDs (2 sockets + 4 `splice()` pipe FDs), opening 300 concurrent connections to `127.0.0.1:9050` failed deterministically at 169 connections on bare metal:

```text
BM_STOCK_127_9050_300CONNS: {'ok': 169, 'err:ConnectionResetError': 131}
systemd-socket-proxyd: Failed to get remote socket: Too many open files
```

Applying [`patches/whonix-anon-ws-disable-stacked-tor-nofile.patch`](../patches/whonix-anon-ws-disable-stacked-tor-nofile.patch) (`LimitNOFILE=65536` and `--connections-max=4096` on the 11 SOCKS forwarder units, leaving control-port `9051` units untouched) passed `300/300` on bare metal:

```text
BM_PATCHED_127_9050_300CONNS: {'ok': 300}
```

## 6. Cold-Boot Persistence Catch on Qubes AppVMs (`qubes-bind-dirs` Ordering)

Testing cold reboot of `sys-whonix` on bare-metal Qubes OS 4.3.2 revealed that `qubes-bind-dirs.service` runs **after** `systemd-modules-load.service`, `systemd-sysctl.service`, and `whonix-firewall.service`. Placing `/etc/sysctl.d/50_user.conf` or `/etc/whonix_firewall.d/50_user.conf` via `qubes-bind-dirs` silently fails to apply at boot (`nf_conntrack_udp_timeout` stayed `30`, `tcp_max_syn_backlog` stayed `128`, custom firewall ports stayed closed).

To persist gateway `/etc` changes cleanly across cold reboots in Qubes OS:
- Either install them in the `whonix-gateway-18` **TemplateVM** (or upstream Whonix package), OR
- Apply them from `/rw/config/rc.local` inside `sys-whonix` (see [`configs/sys-whonix/rc.local`](../configs/sys-whonix/rc.local), verified across cold reboot on bare metal). Note that `/usr/local/etc/torrc.d/50_user.conf` already persists natively via `/rw/usrlocal`.
