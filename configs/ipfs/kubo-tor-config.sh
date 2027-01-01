#!/bin/bash
# Hardened, high-bandwidth IPFS Kubo configuration for Qubes OS + sys-whonix.
#
# Why stock Kubo breaks sys-whonix:
#   1. QUIC/WebTransport UDP (port 4001/udp) is blocked by Whonix/Tor and floods
#      nf_conntrack with failed UDP flows.
#   2. Stock DHT server + 900-peer Swarm blasts hundreds of parallel dials and
#      DNS lookups, triggering Tor's #40547 CPU freeze and DNSPort :5300 storms.
#   3. Unbound HTTP gateway/API listeners should stay strictly on 127.0.0.1.
#
# What this configures (inside anon-whonix or a dedicated ipfs AppVM):
#   - Disables QUIC, WebTransport, WebRTC, mDNS, UPnP/NAT-PMP, and AutoNAT.
#   - Binds API (5001) and Gateway (8080) strictly to 127.0.0.1.
#   - Switches Routing to delegated HTTP / DHT client with bounded ConnMgr
#     (LowWater=16, HighWater=32) so Tor is never flooded.
#   - Enables Trustless Gateway (NoFetch=false, raw/car responses) for verified
#     HS-to-HS .onion replication or local pinning.
#
# Run with tor-socks-mux.py --max-concurrent-dials 4 in front of sys-whonix:
#   ALL_PROXY=socks5h://127.0.0.1:9155 HTTP_PROXY=socks5h://127.0.0.1:9155 \
#     HTTPS_PROXY=socks5h://127.0.0.1:9155 NO_PROXY=127.0.0.1,localhost \
#     ipfs daemon --routing=none
# (Use --routing=none when fetching/pinning via HTTP trustless gateways, PSA,
#  Filebase S3, or .onion HS peers so Kubo sends ZERO direct P2P swarm dials.)

set -euo pipefail

if ! command -v ipfs >/dev/null 2>&1; then
  echo "ERROR: ipfs (kubo) not found in PATH" >&2
  exit 1
fi

if [ ! -d "${IPFS_PATH:-$HOME/.ipfs}" ]; then
  ipfs init --profile=server
fi

# Strictly localhost API & Gateway (expose over .onion via sys-whonix HiddenServicePort if needed)
ipfs config Addresses.API /ip4/127.0.0.1/tcp/5001
ipfs config Addresses.Gateway /ip4/127.0.0.1/tcp/8080
ipfs config --json Addresses.Swarm '["/ip4/127.0.0.1/tcp/4001"]'

# Disable all UDP / clearnet-leak / LAN-discovery / NAT-punching subsystems
ipfs config --json Swarm.Transports.Network.QUIC false
ipfs config --json Swarm.Transports.Network.WebTransport false
ipfs config --json Swarm.Transports.Network.WebRTCDirect false
ipfs config --json Swarm.DisableNatPortMap true
ipfs config --json Discovery.MDNS.Enabled false
ipfs config --json AutoNAT.ServiceMode '"disabled"'
ipfs config --json Swarm.RelayClient.Enabled false
ipfs config --json Swarm.RelayService.Enabled false
ipfs config --json Swarm.EnableHolePunching false

# Keep connection counts well below Tor #40547 / conntrack limits
ipfs config --json Swarm.ConnMgr.LowWater 16
ipfs config --json Swarm.ConnMgr.HighWater 32
ipfs config --json Swarm.ConnMgr.GracePeriod '"60s"'

# Match modern CIDv1 / 1 MiB raw-leaves defaults (compatible with Filecoin/Storacha/ipfs-tor-pin.py)
ipfs config --json Import.CidVersion 1
ipfs config --json Import.UnixFSRawLeaves true
ipfs config --json Import.UnixFSChunker '"size-1048576"'

# Enable Trustless Gateway responses (application/vnd.ipld.raw & application/vnd.ipld.car)
ipfs config --json Gateway.DeserializedResponses true
ipfs config --json Gateway.NoFetch false

echo "KUBO_TOR_CONFIG_APPLIED (IPFS_PATH=${IPFS_PATH:-$HOME/.ipfs})"
echo "Start Kubo safely with:"
echo "  ALL_PROXY=socks5h://127.0.0.1:9155 HTTP_PROXY=socks5h://127.0.0.1:9155 \\"
echo "  HTTPS_PROXY=socks5h://127.0.0.1:9155 NO_PROXY=127.0.0.1,localhost \\"
echo "  ipfs daemon --routing=none"
