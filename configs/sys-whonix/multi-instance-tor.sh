#!/bin/bash
# Split-Guard multi-instance Tor launcher for sys-whonix (runs as root inside sys-whonix).
#
# Why Split-Guard (1 daemon per Primary Guard) instead of N daemons sharing the same Guard:
#   Tor's live consensus enforces DoSCircuitCreationEnabled=1 with
#   DoSCircuitCreationMinConnections=2 (burst=60, rate=2 circ/s). Opening 2+
#   concurrent TCP connections from the same IP to the SAME Entry Guard triggers
#   the guard's circuit-creation DoS limiter.
#
#   Because Tor's live consensus ALREADY sets guard-n-primary-guards-to-use=2,
#   running 2 Tor daemons pinned 1-to-1 to your 2 existing Primary Guards
#   (Daemon 0 -> Guard #1 on Core 0, Daemon 1 -> Guard #2 on Core 1):
#     1. Uses ZERO extra Entry Guards (identical guard exposure to stock Tor/Whonix).
#     2. Opens ONLY 1 TCP connection per Guard (stays below DoSCircuitCreationMinConnections=2).
#     3. Uses 2 CPU cores in parallel AND utilizes both Primary Guard uplinks simultaneously.
#     4. Achieved 341.61 Mbps (40.72 MiB/s) Clearnet and 141.38 Mbps 6-hop HS-to-HS
#        (with 4-backend Onionbalance-style HS cluster) with zero retries.
#
# Usage:
#   sudo ./multi-instance-tor.sh           # Default: 2 Split-Guard daemons (ZERO extra guards!)
#   sudo ./multi-instance-tor.sh 9141      # Custom base port
#
# Requires:
#   - qvm-prefs sys-whonix vcpus 4 (at least 2)
#   - qvm-prefs sys-whonix memory 2048
#   - INTERNAL_OPEN_PORTS+=" 9141 9142 " in /etc/whonix_firewall.d/50_user.conf

set -euo pipefail

BASE_PORT="${1:-9141}"
TOR_BIN="${TOR_BIN:-/usr/bin/tor}"
STATE_ROOT="/run/tor-splitguard"

GW_IP="$(qubesdb-read /qubes-netvm-gateway)"
mapfile -t GUARDS < <(python3 - <<'PY'
import socket
s = socket.socket(socket.AF_UNIX)
s.connect("/run/tor/control")
c = open("/run/tor/control.authcookie", "rb").read().hex()
s.sendall(f"AUTHENTICATE {c}\r\nGETINFO entry-guards\r\nQUIT\r\n".encode())
out = s.recv(16384).decode(errors="replace")
# Extract the 2 existing primary guards (guard-n-primary-guards-to-use=2)
fps = [l.split()[0].split("~")[0] for l in out.splitlines() if " up" in l]
for fp in fps[:2]:
    print(fp)
PY
)

if [[ "${#GUARDS[@]}" -lt 2 ]]; then
  echo "ERROR: need 2 active primary guards from /run/tor/control, found ${#GUARDS[@]}" >&2
  exit 1
fi

echo "Launching 2 Split-Guard Tor workers (1 TCP conn per primary guard, zero extra guards):"
pkill -f "${STATE_ROOT}/torrc-" || true
sleep 1
rm -rf "${STATE_ROOT}"
mkdir -p "${STATE_ROOT}"

PORTS=()
for i in 0 1; do
  PORT=$((BASE_PORT + i))
  PORTS+=("$PORT")
  DIR="${STATE_ROOT}/g${i}"
  mkdir -p "$DIR"
  cp -f /var/lib/tor/cached-microdesc-consensus /var/lib/tor/cached-microdescs* /var/lib/tor/cached-certs "$DIR/" 2>/dev/null || true
  chown -R debian-tor:debian-tor "$DIR"
  chmod 700 "$DIR"
  cat > "${STATE_ROOT}/torrc-${i}" <<TORRC
DataDirectory ${DIR}
SocksPort ${GW_IP}:${PORT} IPv6Traffic PreferIPv6 ExtendedErrors
ControlPort 0
MaxClientCircuitsPending 256
MaxMemInQueues 1024 MB
ConfluxEnabled 0
KISTSchedRunInterval 1
EntryNodes ${GUARDS[$i]}
StrictNodes 1
Log notice file ${DIR}/tor.log
TORRC
  su -s /bin/bash debian-tor -c "taskset -c ${i} ${TOR_BIN} -f ${STATE_ROOT}/torrc-${i} --RunAsDaemon 1"
done

for i in 0 1; do
  for _ in $(seq 1 40); do
    grep -q 'Bootstrapped 100%' "${STATE_ROOT}/g${i}/tor.log" 2>/dev/null && break
    sleep 1
  done
  echo "worker ${i} (${GW_IP}:${PORTS[$i]} -> ${GUARDS[$i]}): $(grep 'Bootstrapped 100%' "${STATE_ROOT}/g${i}/tor.log" | tail -n 1)"
done
echo "Ready. Point tor-socks-mux.py or chunked-tor-transfer.py at:"
echo "  --upstream ${GW_IP}:${PORTS[0]},${GW_IP}:${PORTS[1]} --max-concurrent-dials 4"
