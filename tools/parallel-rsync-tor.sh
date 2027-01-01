#!/bin/bash
# Parallel multi-file rsync over Tor with per-worker SOCKS5 user:pw stream isolation.
# Works in Qubes OS Whonix-Workstation (anon-whonix) -> sys-whonix without modifying rsync.
#
# Modes:
#   --mode ssh     For clearnet exit servers (or double-encrypted HS-to-HS). Uses
#                  /usr/bin/ssh.anondist-orig when present so Whonix's uwt torsocks
#                  wrapper does not collapse workers onto port 9106.
#   --mode daemon  For Tor v3 Onion Services (HS-to-HS) running rsync --daemon.
#                  Uses RSYNC_CONNECT_PROG directly over Tor v3 E2EE (avoids double
#                  SSH encryption CPU overhead; NEVER use over clearnet exit nodes).

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROXYCMD="${SCRIPT_DIR}/socks5-proxycmd.py"

MODE="ssh"
WORKERS=16
PROXY=""
SSH_KEY=""
SSH_PORT=22
CIPHER="aes128-gcm@openssh.com"
EXTRA_RSYNC_ARGS=()
DIRECTION="pull"
REMOTE=""
LOCAL_DIR=""
RSYNC_PASS_FILE=""

usage() {
  cat >&2 <<'EOF'
Usage:
  parallel-rsync-tor.sh [options] --direction pull|push --remote SPEC --local DIR

Examples:
  # Clearnet exit or HS-to-HS over SSH (pull directory):
  parallel-rsync-tor.sh -j 16 --mode ssh --ssh-key ~/.ssh/id_ed25519 --ssh-port 22 \
    --direction pull --remote user@example.onion:/srv/data/ --local ./out/

  # HS-to-HS over rsync:// daemon (lowest CPU; Tor v3 E2EE only):
  parallel-rsync-tor.sh -j 16 --mode daemon --password-file ~/.rsync.pass \
    --direction pull --remote rsync://user@example.onion:873/data/ --local ./out/
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -j|--workers) WORKERS="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --proxy) PROXY="$2"; shift 2 ;;
    --ssh-key) SSH_KEY="$2"; shift 2 ;;
    --ssh-port) SSH_PORT="$2"; shift 2 ;;
    --cipher) CIPHER="$2"; shift 2 ;;
    --direction) DIRECTION="$2"; shift 2 ;;
    --remote) REMOTE="$2"; shift 2 ;;
    --local) LOCAL_DIR="$2"; shift 2 ;;
    --password-file) RSYNC_PASS_FILE="$2"; shift 2 ;;
    --whole-file) EXTRA_RSYNC_ARGS+=(--whole-file); shift ;;
    -h|--help) usage ;;
    *) echo "Unknown argument: $1" >&2; usage ;;
  esac
done

[[ -n "$REMOTE" && -n "$LOCAL_DIR" ]] || usage
mkdir -p "$LOCAL_DIR"

if [[ -z "$PROXY" ]]; then
  if command -v qubesdb-read >/dev/null 2>&1; then
    GW="$(qubesdb-read /qubes-gateway 2>/dev/null || echo 127.0.0.1)"
  else
    GW="127.0.0.1"
  fi
  # Port 9150 on sys-whonix has KeepAliveIsolateSOCKSAuth so each worker keeps its circuit alive
  PROXY="${GW}:9150"
fi

# On Whonix-Workstation, bypass uwt wrapper so custom ProxyCommand handles Tor SOCKS5 directly
if [[ -x /usr/bin/ssh.anondist-orig ]]; then
  SSH_BIN="/usr/bin/ssh.anondist-orig"
else
  SSH_BIN="$(command -v ssh)"
fi

if [[ "$MODE" == "daemon" && "$REMOTE" != *".onion"* ]]; then
  echo "ERROR: --mode daemon is unencrypted rsync:// and must only be used with .onion HS-to-HS targets." >&2
  exit 1
fi

RUN_NONCE="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

ssh_rsh_for_worker() {
  local wid="$1"
  local key_arg=""
  if [[ -n "$SSH_KEY" ]]; then
    key_arg="-i ${SSH_KEY}"
  fi
  printf '%s %s -p %s -c %s -o Compression=no -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=30 -o ProxyCommand="python3 %s --proxy %s --user rs-w%s --password %s-w%s %%h %%p"' \
    "$SSH_BIN" "$key_arg" "$SSH_PORT" "$CIPHER" "$PROXYCMD" "$PROXY" "$wid" "$RUN_NONCE" "$wid"
}

# 1. Enumerate files to transfer
FILE_LIST="${TMP_DIR}/files.txt"
if [[ "$DIRECTION" == "pull" ]]; then
  if [[ "$MODE" == "ssh" ]]; then
    RSH0="$(ssh_rsh_for_worker list)"
    rsync --list-only -r -e "$RSH0" "${REMOTE%/}/" | awk '!/^d/ && NF>=5 { $1=$2=$3=$4=""; sub(/^ +/, ""); print }' > "$FILE_LIST"
  else
    PASS_ARGS=()
    [[ -n "$RSYNC_PASS_FILE" ]] && PASS_ARGS+=(--password-file="$RSYNC_PASS_FILE")
    RSYNC_CONNECT_PROG="python3 ${PROXYCMD} --proxy ${PROXY} --user rs-list --password ${RUN_NONCE}-list %H 873" \
      rsync --list-only -r "${PASS_ARGS[@]}" "${REMOTE%/}/" | awk '!/^d/ && NF>=5 { $1=$2=$3=$4=""; sub(/^ +/, ""); print }' > "$FILE_LIST"
  fi
else
  (cd "$LOCAL_DIR" && find . -type f | sed 's|^\./||' | sort) > "$FILE_LIST"
fi

TOTAL="$(wc -l < "$FILE_LIST")"
if [[ "$TOTAL" -eq 0 ]]; then
  echo "No files found to transfer."
  exit 0
fi

# 2. Round-robin shard files into N worker lists so each worker holds 1 sticky Tor circuit
ACTUAL_WORKERS=$(( TOTAL < WORKERS ? TOTAL : WORKERS ))
python3 - "$FILE_LIST" "$TMP_DIR" "$ACTUAL_WORKERS" <<'PY'
import sys
files = [l.rstrip("\n") for l in open(sys.argv[1]) if l.strip()]
out_dir, n = sys.argv[2], int(sys.argv[3])
buckets = [[] for _ in range(n)]
for i, f in enumerate(files):
    buckets[i % n].append(f)
for w, b in enumerate(buckets):
    open(f"{out_dir}/shard_{w}.txt", "w").write("\n".join(b) + "\n")
PY

echo "Transferring ${TOTAL} files across ${ACTUAL_WORKERS} isolated Tor circuits (mode=${MODE}, proxy=${PROXY})..."

PIDS=()
for w in $(seq 0 $((ACTUAL_WORKERS - 1))); do
  SHARD="${TMP_DIR}/shard_${w}.txt"
  (
    COMMON_ARGS=(-a --no-compress --files-from="$SHARD" --relative "${EXTRA_RSYNC_ARGS[@]}")
    if [[ "$MODE" == "ssh" ]]; then
      RSH="$(ssh_rsh_for_worker "$w")"
      if [[ "$DIRECTION" == "pull" ]]; then
        rsync "${COMMON_ARGS[@]}" -e "$RSH" "${REMOTE%/}/" "${LOCAL_DIR%/}/"
      else
        rsync "${COMMON_ARGS[@]}" -e "$RSH" "${LOCAL_DIR%/}/" "${REMOTE%/}/"
      fi
    else
      PASS_ARGS=()
      [[ -n "$RSYNC_PASS_FILE" ]] && PASS_ARGS+=(--password-file="$RSYNC_PASS_FILE")
      export RSYNC_CONNECT_PROG="python3 ${PROXYCMD} --proxy ${PROXY} --user rs-w${w} --password ${RUN_NONCE}-w${w} %H 873"
      if [[ "$DIRECTION" == "pull" ]]; then
        rsync "${COMMON_ARGS[@]}" "${PASS_ARGS[@]}" "${REMOTE%/}/" "${LOCAL_DIR%/}/"
      else
        rsync "${COMMON_ARGS[@]}" "${PASS_ARGS[@]}" "${LOCAL_DIR%/}/" "${REMOTE%/}/"
      fi
    fi
  ) > "${TMP_DIR}/worker_${w}.log" 2>&1 &
  PIDS+=("$!")
done

FAIL=0
for i in "${!PIDS[@]}"; do
  if ! wait "${PIDS[$i]}"; then
    echo "Worker $i failed:" >&2
    cat "${TMP_DIR}/worker_${i}.log" >&2
    FAIL=$((FAIL + 1))
  fi
done

if [[ "$FAIL" -gt 0 ]]; then
  echo "Completed with ${FAIL}/${ACTUAL_WORKERS} worker failures." >&2
  exit 1
fi
echo "All ${ACTUAL_WORKERS} workers finished cleanly (${TOTAL} files)."
