#!/bin/bash
# Run in dom0 to size sys-whonix for sustained multi-circuit high-bandwidth Tor.
# Setting initial memory to 2048 MiB prevents Linux from sizing nf_conntrack
# down to 3584 entries from Qubes's 500 MiB default boot RAM, and prevents Tor
# from auto-sizing MaxMemInQueues too low or swapping during 100-circuit bursts.
# Setting vcpus to 4 lets Tor's worker threads handle ntor handshakes off core 0.
set -euo pipefail

VM="${1:-sys-whonix}"
qvm-prefs "$VM" memory 2048
qvm-prefs "$VM" maxmem 4096
qvm-prefs "$VM" vcpus 4
echo "Updated $VM prefs (restart $VM to apply):"
qvm-prefs "$VM" | grep -E '^(memory|maxmem|vcpus)\b'
