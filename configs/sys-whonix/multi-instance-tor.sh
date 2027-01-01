#!/bin/bash
# Optional multi-instance Tor launcher for sys-whonix (runs as root inside sys-whonix).
# Launches N unmodified /usr/bin/tor worker daemons pinned to distinct vCPUs
# (ports 9141..9140+N) while pinning ALL workers to the exact active Entry Guard(s)
# already chosen by tor@default so guard exposure does not increase.
#
# Requires:
#   - qvm-prefs sys-whonix vcpus N (e.g. 4)
#   - qvm-prefs sys-whonix memory 2048
#   - INTERNAL_OPEN_PORTS+=" 9141 9142 9143 9144 " in /etc/whonix_firewall.d/50_user.conf

set -euo pipefail

WORKERS="${1:-4}"
BASE_PORT="${2:-9141}"
TOR_BIN="${TOR_BIN:-/usr/bin/tor}"
STATE_ROOT="/run/tor-highbw"

if [[ "$WORKERS" -lt 1 || "$WORKERS" -gt 8 ]]; then
  echo "Usage: $0 [workers: 1..8] [base_port: 9141]" >&2
  exit 2
fi

GW_IP="$(qubesdb-read /qubes-netvm-gateway)"
GUARDS="$(python3 - <<'PY'
import socket
s = socket.socket(socket.AF_UNIX)
s.connect("/run/tor/control")
c = open("/run/tor/control.authcookie", "rb").read().hex()
s.sendall(f"AUTHENTICATE {c}\r\nGETINFO entry-guards\r\nQUIT\r\n".encode())
out = s.recv(16384).decode(errors="replace")
fps = [l.split()[0].split("~")[0] for l in out.splitlines() if " up" in l]
print(",".join(fps[:2]))
PY
)"

if [[ -z "$GUARDS" ]]; then
  echo "ERROR: could not read active Entry Guards from /run/tor/control" >&2
  exit 1
fi

echo "Pinning ${WORKERS} Tor workers to existing Entry Guard(s): ${GUARDS}"

pkill -f "${STATE_ROOT}/torrc-" || true
sleep 1
rm -rf "${STATE_ROOT}"
mkdir -p "${STATE_ROOT}"

PORTS=()
for i in $(seq 0 $((WORKERS - 1))); do
  PORT=$((BASE_PORT + i))
  PORTS+=("$PORT")
  DIR="${STATE_ROOT}/w${i}"
  mkdir -p "$DIR"
  chown -R debian-tor:debian-tor "$DIR"
  chmod 700 "$DIR"
  cat > "${STATE_ROOT}/torrc-${i}" <<TORRC
DataDirectory ${DIR}
SocksPort ${GW_IP}:${PORT} IPv6Traffic PreferIPv6 ExtendedErrors
ControlPort 0
MaxClientCircuitsPending 128
MaxMemInQueues 512 MB
ConfluxEnabled 0
EntryNodes ${GUARDS}
StrictNodes 0
Log notice file ${DIR}/tor.log
TORRC
  su -s /bin/bash debian-tor -c "taskset -c ${i} ${TOR_BIN} -f ${STATE_ROOT}/torrc-${i} --RunAsDaemon 1"
done

for i in $(seq 0 $((WORKERS - 1))); do
  for _ in $(seq 1 40); do
    grep -q 'Bootstrapped 100%' "${STATE_ROOT}/w${i}/tor.log" 2>/dev/null && break
    sleep 1
  done
  echo "worker ${i} (${GW_IP}:$((BASE_PORT + i))): $(grep 'Bootstrapped 100%' "${STATE_ROOT}/w${i}/tor.log" | tail -n 1)"
done
echo "Ready. Point tor-socks-mux.py at: --upstream $(printf '%s' "${GW_IP}:${PORTS[0]}"; for p in "${PORTS[@]:1}"; do printf ',%s:%s' "$GW_IP" "$p"; done)"
