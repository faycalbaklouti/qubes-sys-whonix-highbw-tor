# Root-Cause Analysis: `libevent` `Operation not permitted`, `getsockopt()` `No such file or directory`, and FD Exhaustion Under Load

All observations below were captured live on Qubes OS 4.3.2 (`kernel 6.18.51-1.qubes.fc41.x86_64`, `xen-hypervisor 4.19.5-2`) running stock `whonix-gateway-18` (`sys-whonix`, `Tor 0.4.9.11`, `libevent 2.1.12-stable`) and `whonix-workstation-18` (`anon-whonix`).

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

Two interactions specific to Qubes OS and Kicksecure amplify these limits:

1. Linux computes `nf_conntrack_buckets` and `nf_conntrack_max` from RAM visible when `nf_conntrack` loads at boot (`500 MiB` -> `3584`). When Xen later balloons `sys-whonix` up to `4000 MiB`, `nf_conntrack_max` remains stuck at `3584`.
2. Kicksecure `security-misc` disables TCP timestamps and `TIME_WAIT` reuse (`tcp_timestamps=0`, `tcp_tw_reuse=0`), so closed TCP connections retain conntrack entries for `120s` (`nf_conntrack_tcp_timeout_time_wait`).

## 2. Exact Error #1: `Warning from libevent: Error Operation not permitted (1) while writing response to port; dropping`

### Source location

This string comes from `libevent`'s `evdns` UDP server (`evdns_server_port_send_reply` in `libevent-2.1.so`), used by Tor's `DNSPort` (`:5300`). `sendto()` on the UDP reply socket fails with `errno = 1` (`EPERM`).

### Two independent triggers reproduced live

**Trigger A (conntrack exhaustion at `3584/3584`):**
Opening rapid short-lived connections from `anon-whonix` to `sys-whonix` fills `nf_conntrack` to `3584/3584`. The kernel logs:

```text
nf_conntrack: nf_conntrack: table full, dropping packet
```

When Tor's `DNSPort` replies to an in-flight UDP query whose conntrack entry was dropped or evicted, `whonix-firewall`'s `inet filter output` chain matches:

```nft
ct state invalid counter packets 4 bytes 264 reject
```

Netfilter returns `-EPERM` directly to userspace `sendto()`, and Tor logs:

```text
[warn] Warning from libevent: Error Operation not permitted (1) while writing response to port; dropping
```

**Trigger B (UDP conntrack expiry after 30s even when conntrack is NOT full):**
Even after raising `nf_conntrack_max = 65536` (with only `207/65536` entries in use), `net.netfilter.nf_conntrack_udp_timeout = 30` is shorter than Tor's `60s` circuit build timeout (`Resetting timeout to 60000ms`) and far shorter than the 49-85s connect stalls observed under 100-circuit load with `MaxClientCircuitsPending = 32`.

When a workstation UDP DNS query to port `53` (NAT-redirected to `DNSPort :5300`) receives its Tor response after `>30s`, the original conntrack entry has already expired. The outgoing UDP reply from `debian-tor` hits `ct state invalid counter reject` in `whonix-firewall`'s `output` chain and fails with `EPERM (1)`:

```text
CT_NOW=207/65536
[warn] Warning from libevent: Error Operation not permitted (1) while writing response to port; dropping
ct state invalid counter packets 6 bytes 396 reject
```

Raising `net.netfilter.nf_conntrack_udp_timeout = 120` alongside `hashsize=16384` / `nf_conntrack_max=65536` prevents both triggers.

## 3. Exact Error #2: `getsockopt() failed: No such file or directory` / `Fetching original destination failed. Closing.`

### Source location

In Tor (`src/core/or/connection_edge.c`, `connection_ap_get_original_destination()`):

```c
rv = getsockopt(ENTRY_TO_CONN(conn)->s, SOL_IP, SO_ORIGINAL_DST,
                (struct sockaddr*)&orig_dst, &orig_dst_len);
if (rv < 0) {
  int e = tor_socket_errno(ENTRY_TO_CONN(conn)->s);
  log_warn(LD_NET, "getsockopt() failed: %s", tor_socket_strerror(e));
  return -1;
}
```

Followed by `src/core/or/connection_edge.c:2915`:

```c
log_warn(LD_APP, "Fetching original destination failed. Closing.");
```

### Trigger reproduced live

`whonix-firewall` redirects non-SOCKS5 TCP connections from workstations to Tor's `TransPort` (`:9040`). In Linux, `SO_ORIGINAL_DST` calls `getorigdst()` -> `nf_conntrack_find_get()`. If the conntrack entry is missing when Tor calls `accept()` and `getsockopt()` (for example, a client aborts/times out during a Tor main-loop stall and `nf_conntrack_tcp_timeout_close = 10s` expires, or `early_drop()` evicts entries when `nf_conntrack_max = 3584` is full, or a client connects directly to `:9040` without NAT), `getorigdst()` returns `-ENOENT`:

```text
[warn] getsockopt() failed: No such file or directory
[warn] Fetching original destination failed. Closing.
```

Fixing conntrack capacity and circuit-build stalls removes the load-induced trigger, and bulk transfer tools should always use explicit SOCKS5h (`:9149` / `:9150` / `:9050`) rather than transparent proxying.

## 4. Workstation FD Exhaustion at 169 Connections (`anon-ws-disable-stacked-tor`)

On `anon-whonix`, stock Whonix forwards `127.0.0.1:9050` and `127.0.0.1:9150` to `sys-whonix` using `systemd-socket-proxyd` units generated by `/usr/libexec/anon-ws-disable-stacked-tor/systemd-unit-files-generator`.

Inspecting the live process on Whonix-Workstation 18:

```text
Max open files   1024   524288   files
```

Each active connection in `systemd-socket-proxyd` holds 6 file descriptors (1 client socket, 1 upstream socket, and 2 bidirectional `splice()` pipes = 4 pipe FDs). Opening 300 concurrent SOCKS5 connections to `127.0.0.1:9050` failed deterministically after 169 connections (`169 * 6 = 1014` FDs):

```text
300_CONNS_127_9050: {'ok': 169, 'err:ConnectionResetError:[Errno 104] Connection reset by peer': 131}
systemd-socket-proxyd[3009]: Failed to get remote socket: Too many open files
systemd-socket-proxyd[3009]: Failed to allocate pipe buffer: Too many open files
```

Even with `LimitNOFILE` raised, `systemd-socket-proxyd` also caps concurrent connections at `256` unless `--connections-max=` is passed.

Adding `LimitNOFILE=65536` and `--connections-max=4096` fixes `anon-ws-disable-stacked-tor` for all localhost-bound clients. For maximum throughput and lower CPU usage, high-bandwidth clients can also connect directly to `$(qubesdb-read /qubes-gateway):9150` (or `:9149`), skipping `systemd-socket-proxyd` completely.

## 5. Circuit Build Serialization (`MaxClientCircuitsPending = 32`)

Opening 100 concurrent `user:pw` isolated SOCKS5 connections against stock `sys-whonix` immediately hit Tor's default pending circuit limit:

```text
[notice] We'd like to launch a circuit to handle a connection, but we already have 32 general-purpose client circuits pending. Waiting until some finish. [19675 similar message(s) suppressed in last 660 seconds]
[notice] Your network connection speed appears to have changed. Resetting timeout to 60000ms after 18 timeouts and 110 buildtimes.
```

Because Conflux builds two circuit legs per clearnet set, 32 pending circuits allows only ~16 new clearnet circuit sets to construct concurrently. Median connect latency climbed to 49-80s and 89/100 streams timed out during a 100-stream bulk test (`0.49 Mbps`), whereas raising `MaxClientCircuitsPending` allows concurrent circuit establishment without stalling.
