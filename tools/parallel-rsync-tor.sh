#!/bin/bash
# Parallel multi-file rsync over Tor with per-worker SOCKS5 user:pw stream isolation.
# Works in Qubes OS Whonix-Workstation (anon-whonix) -> sys-whonix without modifying rsync.
#
# Uses byte-preserving NUL-delimited (--from0) manifests so filenames with spaces,
# leading spaces, `#`, or newlines are transferred without corruption, and preserves
# empty directories and symlinks.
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
if [[ "$WORKERS" -lt 1 ]]; then
  echo "ERROR: --workers must be >= 1" >&2
  exit 2
fi
mkdir -p "$LOCAL_DIR"

if [[ -z "$PROXY" ]]; then
  if command -v qubesdb-read >/dev/null 2>&1; then
    GW="$(qubesdb-read /qubes-gateway 2>/dev/null || echo 127.0.0.1)"
  else
    GW="127.0.0.1"
  fi
  PROXY="${GW}:9150"
fi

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

# 1. Build a NUL-delimited byte-preserving manifest of entries to transfer.
#    For SSH pull, enumerate directly with remote `find -print0` (preserves
#    exact bytes: multiple/leading spaces, `#`, newlines, symlinks, empty dirs).
#    For daemon pull, parse `rsync --list-only --out-format` without collapsing whitespace.
MANIFEST="${TMP_DIR}/manifest.nul"
if [[ "$DIRECTION" == "pull" ]]; then
  if [[ "$MODE" == "ssh" ]]; then
    REMOTE_HOST="${REMOTE%%:*}"
    REMOTE_PATH="${REMOTE#*:}"
    REMOTE_PATH="${REMOTE_PATH%/}"
    KEY_ARGS=()
    [[ -n "$SSH_KEY" ]] && KEY_ARGS=(-i "$SSH_KEY")
    "$SSH_BIN" "${KEY_ARGS[@]}" -p "$SSH_PORT" -c "$CIPHER" -o Compression=no -o BatchMode=yes \
      -o StrictHostKeyChecking=accept-new \
      -o ProxyCommand="python3 ${PROXYCMD} --proxy ${PROXY} --user rs-list --password ${RUN_NONCE}-list %h %p" \
      "$REMOTE_HOST" "cd -- $(printf '%q' "$REMOTE_PATH") && find . \( -type f -o -type l -o \( -type d -empty \) \) -print0" > "$MANIFEST"
  else
    PASS_ARGS=()
    [[ -n "$RSYNC_PASS_FILE" ]] && PASS_ARGS+=(--password-file="$RSYNC_PASS_FILE")
    RAW_LIST="${TMP_DIR}/raw_list.txt"
    RSYNC_CONNECT_PROG="python3 ${PROXYCMD} --proxy ${PROXY} --user rs-list --password ${RUN_NONCE}-list %H 873" \
      rsync --list-only -r "${PASS_ARGS[@]}" "${REMOTE%/}/" > "$RAW_LIST"
    python3 - "$RAW_LIST" "$MANIFEST" <<'PY'
import re, sys
# rsync --list-only lines: "<perms> <size> <YYYY/MM/DD> <HH:MM:SS> <exact name>"
# Preserve leading/multiple spaces and '#' verbatim; drop non-empty parent dirs only if files exist.
line_re = re.compile(rb"^([\-dlcbps][rwxstST\-]{9})\s+[\d,]+\s+\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}\s(.*)$")
files_and_links = []
dirs = []
for raw in open(sys.argv[1], "rb").read().splitlines():
    m = line_re.match(raw)
    if not m:
        continue
    perms, name = m.group(1), m.group(2)
    if name == b".":
        continue
    if perms.startswith(b"l") and b" -> " in name:
        name = name.split(b" -> ", 1)[0]
    if perms.startswith(b"d"):
        dirs.append(name)
    else:
        files_and_links.append(name)
# Include empty directories (dirs not a prefix of any other entry)
all_paths = files_and_links + dirs
empty_dirs = [d for d in dirs if not any(p.startswith(d + b"/") for p in all_paths)]
with open(sys.argv[2], "wb") as out:
    for entry in files_and_links + empty_dirs:
        out.write(b"./" + entry + b"\x00")
PY
  fi
else
  (cd "$LOCAL_DIR" && find . \( -type f -o -type l -o \( -type d -empty \) \) -print0) > "$MANIFEST"
fi

# 2. Round-robin shard NUL-delimited entries into worker shards
ACTUAL_WORKERS="$(python3 - "$MANIFEST" "$TMP_DIR" "$WORKERS" <<'PY'
import sys
raw = open(sys.argv[1], "rb").read()
entries = [e for e in raw.split(b"\x00") if e and e != b"."]
if not entries:
    print(0)
    raise SystemExit(0)
out_dir, n = sys.argv[2], min(int(sys.argv[3]), len(entries))
buckets = [[] for _ in range(n)]
for i, e in enumerate(entries):
    buckets[i % n].append(e)
for w, b in enumerate(buckets):
    with open(f"{out_dir}/shard_{w}.nul", "wb") as f:
        f.write(b"\x00".join(b) + b"\x00")
print(n)
PY
)"

TOTAL="$(python3 - "$MANIFEST" <<'PY'
import sys
raw = open(sys.argv[1], "rb").read()
print(len([e for e in raw.split(b"\x00") if e and e != b"."]))
PY
)"

if [[ "$ACTUAL_WORKERS" -eq 0 ]]; then
  echo "No entries found to transfer."
  exit 0
fi

echo "Transferring ${TOTAL} entries across ${ACTUAL_WORKERS} isolated Tor circuits (mode=${MODE}, proxy=${PROXY})..."

PIDS=()
for w in $(seq 0 $((ACTUAL_WORKERS - 1))); do
  SHARD="${TMP_DIR}/shard_${w}.nul"
  (
    COMMON_ARGS=(-a --no-compress --from0 --files-from="$SHARD" --relative "${EXTRA_RSYNC_ARGS[@]}")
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
echo "All ${ACTUAL_WORKERS} workers finished cleanly (${TOTAL} entries)."
