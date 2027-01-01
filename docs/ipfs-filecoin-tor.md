# High-Bandwidth IPFS & Filecoin Pinning and Retrieval over Qubes OS (`sys-whonix`)

Standard IPFS (`kubo`) and Filecoin tools perform poorly — or stall `sys-whonix` completely — out of the box over Tor:

1. **UDP QUIC / WebTransport / mDNS / DHT floods:** Stock Kubo opens UDP `4001` (blocked by Whonix/Tor), blasts hundreds of concurrent peer dials and DNS lookups, fills stock `sys-whonix` `nf_conntrack=3584`, triggers `DNSPort :5300` `libevent EPERM`, and freezes unmodified Tor `0.4.9.11` via `tpo/core/tor#40547`.
2. **Single-circuit uploads and downloads:** A single HTTP `POST` or Bitswap stream caps out at `10–30 Mbps` Clearnet (`~6 Mbps` 6-hop `.onion`), and a circuit drop near the end restarts the entire transfer.
3. **Zero-trust exit advantage of IPFS/Filecoin:** Because every IPFS block and UnixFS DAG is content-addressed by its cryptographic SHA-256 multihash (CID), you can stripe one CID across **16–36 isolated Tor circuits** AND **multiple independent gateways** with **zero trust in any Tor exit node or gateway** — any tampered byte fails CID verification and retries automatically on a fresh circuit.

All tools below work with **100% unmodified stock `/usr/bin/tor 0.4.9.11`**, **standard 3-hop Clearnet / 6-hop `.onion` circuits**, and **zero extra Entry Guards** (`1x` clean `sys-whonix` or `2x Split-Guard`).

## 1. Filecoin Pin / FWSS (`filecoin-project/filecoin-pin` / Curio PDP) over Qubes + `sys-whonix`

**Filecoin Pin** (`npm install -g filecoin-pin`, backed by Filecoin Warm Storage Service / **FWSS**, `synapse-sdk`, and Curio PDP storage providers) is a Node.js/TypeScript CLI using `undici` `fetch()`.

Why `filecoin-pin` fails or slows down over `sys-whonix` by default:
- Node.js `undici` (`EnvHttpProxyAgent`) **ignores `ALL_PROXY=socks5h://...`** and supports **only HTTP `CONNECT` proxies (`HTTP_PROXY=http://...`)**. Without an HTTP `CONNECT` frontend, `filecoin-pin` falls back to `TransPort :9040` + UDP `DNSPort :5300` (single-circuit + `libevent EPERM` + `#40547` risk).

### Step A — Start the Go HTTP `CONNECT` + SOCKS5 Tor Multiplexer (`tools/tor-http-socks-mux.go`)
Build once (zero external dependencies):
```bash
CGO_ENABLED=0 go build -o tor-http-socks-mux tools/tor-http-socks-mux.go
CGO_ENABLED=0 go build -o ipfs-tor-pin tools/ipfs-tor-pin.go
CGO_ENABLED=0 go build -o fast-tor-get tools/fast-tor-get.go
```

Run inside `anon-whonix` (or your Fedora AppVM routed through `sys-whonix`):
```bash
GW=$(qubesdb-read /qubes-gateway)
./tor-http-socks-mux \
  --http-listen 127.0.0.1:9156 --socks-listen 127.0.0.1:9155 \
  --upstream "${GW}:9050" --mode per-conn --max-concurrent-dials 4
# (Or --upstream "${GW}:9141,${GW}:9142" with 2x Split-Guard, zero extra guards!)
```
Every HTTPS `CONNECT` connection from `filecoin-pin` (Filecoin RPC, IPNI, Curio SP #1, Curio SP #2) gets its own isolated RFC 1929 `user:pw` Tor circuit with remote SOCKS5h DNS (zero UDP `:5300` leaks; verified 4/4 unique Tor exit IPs on live 3-hop Tor).

### Step B — Run `filecoin-pin` (FWSS) through `http://127.0.0.1:9156`
- **Node.js 24+ (native `NODE_USE_ENV_PROXY=1`):**
  ```bash
  NODE_USE_ENV_PROXY=1 \
  HTTP_PROXY=http://127.0.0.1:9156 HTTPS_PROXY=http://127.0.0.1:9156 \
  NO_PROXY=127.0.0.1,localhost \
  filecoin-pin add --copies 2 ./dataset.tar
  ```
- **Node.js 20/22 (using `tools/node-tor-proxy.cjs` preload shim):**
  ```bash
  NODE_OPTIONS="--require ./tools/node-tor-proxy.cjs" \
  HTTP_PROXY=http://127.0.0.1:9156 HTTPS_PROXY=http://127.0.0.1:9156 \
  NO_PROXY=127.0.0.1,localhost \
  filecoin-pin add --copies 2 ./dataset.tar
  ```
- **Faster CAR packing for large datasets:** Pack the CARv1 in Go (`./ipfs-tor-pin car-pack -o ./out ./large.tar`), then import directly with `filecoin-pin import ./out/<cid>.car` (same `bafybei...` CIDv1).
- **High-speed multi-SP FWSS retrieval over Tor (`fwss-fetch`):** Queries IPNI (`cid.contact`) over Tor `socks5h://` to discover all advertised Filecoin Warm Storage / Curio HTTP providers for your CID, then stripes the download across **all providers + 24–36 isolated Tor circuits** with CID verification:
  ```bash
  GW=$(qubesdb-read /qubes-gateway)
  # Discover FWSS / Curio HTTP providers for a CID via IPNI over Tor:
  ./ipfs-tor-pin fwss-fetch --discover-only --proxy "${GW}:9050" <CID>

  # Download across all discovered FWSS providers + 24 Tor circuits (add --trustless for per-block SHA-256):
  ./ipfs-tor-pin fwss-fetch -o ./dataset.bin -w 24 --handshake-gate 4 \
    --proxy "${GW}:9050" --gateway https://trustless.filebase.io <CID>
  ```

## 2. Compiled Go Tool: `tools/ipfs-tor-pin.go` & Verified Live Tor Results

Tested live over 2x Split-Guard unmodified stock Tor `0.4.9.11` (zero extra guards) against official IPFS Kubo `v0.43.2`, live IPNI (`cid.contact`), and public trustless gateways ([`benchmarks/speed-breakthrough-lab/ipfs_fwss_live.json`](../benchmarks/speed-breakthrough-lab/ipfs_fwss_live.json)):

| Live IPFS / FWSS over Tor Test | Result | Verification |
|---|---|---|
| Range `fetch --verify-cid` (`256 MiB`, Kubo `v0.43.2`, 3-hop Tor `w=32`) | **`139.87 Mbps`** (`184.9` median / `224.7 Mbps` peak) | Exact Kubo CIDv1 + SHA-256 match |
| Trustless block-by-block `fetch --trustless` (`256 MiB` = `259` blocks, `w=24`) | **`117.71 Mbps`** (`0` retries) | **259/259** IPLD blocks SHA-256 verified + CAR saved |
| 6-Hop `.onion` HS `upload-car` (`64 MiB` -> `6` CARv1 shards -> Kubo `:5001`) | **`10.98 Mbps`** (`PinErrorMsg: ""`) | Pinned remotely in Kubo over 6-hop `.onion` |
| 6-Hop `.onion` HS `fetch --trustless` of newly pinned `64 MiB` CID (`w=16`) | **`8.37 Mbps`** | **65/65** blocks SHA-256 verified |
| `tor-http-socks-mux` HTTP `CONNECT` -> Tor SOCKS5h isolation (`4` HTTPS calls) | **4/4 unique Tor exit IPs** (`IsTor: true`) | Works with Node.js `filecoin-pin` / FWSS |
| `fwss-fetch --discover-only` (`cid.contact` over Tor) + `verify-pin` | **5 live SPs** (`ezpdpz.net`, `aur.lu`, `filebase`, `pinata`) | `VERIFY_PIN_OK` (`codec=0x70`, multihash verified) |

Build both static binaries once:

```bash
CGO_ENABLED=0 go build -o ipfs-tor-pin tools/ipfs-tor-pin.go
CGO_ENABLED=0 go build -o fast-tor-get tools/fast-tor-get.go
```

### A. Multi-Circuit Trustless CID-Verified Retrieval (`fetch --trustless`)
Fetches the UnixFS DAG root (`?format=raw`), walks balanced DAG-PB trees, downloads leaf blocks concurrently across `W` **persistent keep-alive** isolated `user:pw` Tor circuits (gated at `--handshake-gate 4`) and multiple trustless gateways (`Accept: application/vnd.ipld.raw`), **cryptographically verifies every single block's SHA-256 multihash against its CID**, and writes the output atomically (plus optional `--save-car` for local Kubo import or Filecoin archiving):

```bash
GW=$(qubesdb-read /qubes-gateway)
./ipfs-tor-pin fetch --trustless \
  -o ./dataset.bin --save-car ./dataset.car \
  -w 24 --handshake-gate 4 --proxy "${GW}:9050" \
  --gateway https://trustless-gateway.link \
  --gateway https://ipfs.io \
  --gateway https://dweb.link \
  bafybei...
```

### B. Multi-Circuit HTTP Range Retrieval + Final CID Verification (`fetch --verify-cid`)
For maximum sustained throughput (`200–400+ Mbps` over Clearnet, `48–170+ Mbps` over `.onion` HS gateways) when downloading large UnixFS files from HTTP-Range-capable IPFS/Filecoin gateways (Kubo, Rainbow, Pinata, Filebase, Lighthouse, Boost/Curio HTTP retrieval), `fetch` invokes `fast-tor-get` with HTTP/1.1 pipelining (`--pipeline 2`), adaptive `2–4 MiB` chunks, slow-circuit eviction, and warm tail hedging, then verifies the UnixFS CIDv1 (`--verify-cid`):

```bash
GW=$(qubesdb-read /qubes-gateway)
./ipfs-tor-pin fetch --verify-cid \
  -o ./dataset.bin -w 24 --handshake-gate 4 --proxy "${GW}:9050" \
  --gateway https://ipfs.io \
  --gateway https://dweb.link \
  bafybei...
```

### C. Parallel Multi-Circuit Sharded CARv1 Upload & Pin (`car-pack` / `upload-car`)
Instead of pushing one giant file over a single Tor circuit, `upload-car` packs your file into canonical UnixFS DAG + **CARv1 shards** (`--block-kb 1024 --shard-mb 16`, matching Kubo `--cid-version=1 --raw-leaves --chunker=size-1048576` byte-for-byte), uploads all leaf shards **in parallel across `W` isolated Tor circuits**, and uploads the root manifest CAR last so the complete DAG pins cleanly:

```bash
GW=$(qubesdb-read /qubes-gateway)

# 1. Upload & pin directly into a remote Kubo node (over Clearnet or 6-hop .onion HS!):
./ipfs-tor-pin upload-car \
  --endpoint "http://<your-kubo-node>.onion:5001/api/v0/dag/import?pin-roots=true" \
  -w 12 --shard-mb 16 --handshake-gate 4 --proxy "${GW}:9050" \
  ./large-dataset.tar

# 2. Or pack offline CARv1 archive(s) ready for Filecoin deals (Boost/Curio/Storacha/Lighthouse):
./ipfs-tor-pin car-pack -o ./car-out/ --shard-mb 64 ./large-dataset.tar
```

### D. Standard IPFS Pinning Services API (PSA) over Tor (`pin-remote` & `verify-pin`)
Pin an existing CID (or poll pin status until `pinned`) on Pinata, Filebase, Crust, Estuary, or any spec-compliant PSA endpoint strictly over `socks5h://` (zero UDP DNS leaks):

```bash
GW=$(qubesdb-read /qubes-gateway)

./ipfs-tor-pin pin-remote add \
  --psa-endpoint https://api.filebase.io/v1/ipfs \
  --bearer-token "$PSA_TOKEN" \
  --cid bafybei... --name "backup-2027" --wait \
  --proxy "${GW}:9050"

# Verify the pinned CID is live & multihash-valid via Tor:
./ipfs-tor-pin verify-pin --proxy "${GW}:9050" \
  --gateway https://ipfs.filebase.io \
  --gateway https://trustless-gateway.link \
  bafybei...
```

## 2. Filecoin / IPFS S3 Multipart Parallel Upload (`rclone` + Filebase over Tor)

For large uploads (`100 MiB – 50 GiB`) to S3-compatible IPFS/Filecoin pinning backends like **Filebase**, `rclone`'s S3 multipart uploader splits one object into parallel `16 MiB` parts — and with our patched `rclone` (`patches/rclone-socks5-isolate.patch`) or `tor-socks-mux.py --max-concurrent-dials 4`, every part uploads simultaneously over its own isolated Tor circuit while Filebase pins the assembled object on IPFS/Filecoin:

```bash
GW=$(qubesdb-read /qubes-gateway)

# With patched rclone (keep-alive circuit reuse + isolated circuits):
rclone copyto ./dataset.tar filebase:my-ipfs-bucket/dataset.tar \
  --http-proxy "socks5h://u__SEQ__:p__RAND__@${GW}:9050" \
  --disable-http2 \
  --s3-chunk-size 16M --s3-upload-concurrency 16 --transfers 8

# Or with stock Debian rclone via tor-socks-mux.py --max-concurrent-dials 4:
ALL_PROXY=socks5h://127.0.0.1:9155 HTTPS_PROXY=socks5h://127.0.0.1:9155 \
  rclone copyto ./dataset.tar filebase:my-ipfs-bucket/dataset.tar \
  --disable-http2 --s3-chunk-size 16M --s3-upload-concurrency 16
```

## 3. Running Local IPFS Kubo Safely Behind `sys-whonix`

Apply [`configs/ipfs/kubo-tor-config.sh`](../configs/ipfs/kubo-tor-config.sh) inside `anon-whonix` (or a dedicated `ipfs-vm` AppVM) to disable UDP QUIC, WebTransport, WebRTC, mDNS, UPnP, and AutoNAT, bind API/Gateway strictly to `127.0.0.1`, match CIDv1 1 MiB raw-leaves defaults, and cap `Swarm.ConnMgr` below Tor `#40547` thresholds.

Start Kubo behind `tor-socks-mux.py --max-concurrent-dials 4` with `--routing=none` when pinning/fetching via HTTP gateways, PSA, or private `.onion` Kubo peers (so Kubo makes zero direct clearnet/DHT P2P dials):

```bash
GW=$(qubesdb-read /qubes-gateway)
python3 tools/tor-socks-mux.py --listen 127.0.0.1:9155 \
  --upstream "${GW}:9050" --mode pool --pool-size 16 --max-concurrent-dials 4 &

ALL_PROXY=socks5h://127.0.0.1:9155 HTTP_PROXY=socks5h://127.0.0.1:9155 \
  HTTPS_PROXY=socks5h://127.0.0.1:9155 NO_PROXY=127.0.0.1,localhost \
  ipfs daemon --routing=none
```

To expose a private **6-hop `.onion` IPFS pinning/gateway node** from a server/qube, forward `HiddenServicePort 80 127.0.0.1:8080` (gateway) and/or `HiddenServicePort 5001 127.0.0.1:5001` (API, protected with Tor v3 Client Authorization `HiddenServiceAuthorizeClient` or reverse-proxy auth!) — never expose unauthenticated Kubo API `:5001` publicly.
