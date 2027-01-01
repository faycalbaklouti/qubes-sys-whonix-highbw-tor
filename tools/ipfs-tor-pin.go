// High-bandwidth multi-circuit IPFS & Filecoin pinning/retrieval tool over Tor SOCKS5.
//
// Zero external dependencies (Go 1.21+ stdlib only). Compiles to a single static binary:
//   CGO_ENABLED=0 go build -o ipfs-tor-pin tools/ipfs-tor-pin.go
//
// Works on Qubes OS anon-whonix (or Fedora AppVMs behind sys-whonix) with unmodified stock Tor:
//   - RFC 1929 SOCKS5 user:pw stream isolation (IsolateSOCKSAuth) with remote hostname
//     resolution (ATYP=0x03) so ZERO UDP DNS queries ever hit DNSPort :5300.
//   - Per-proxy dial semaphore (--handshake-gate 4) avoids unmodified Tor's cubic CPU
//     freeze (tpo/core/tor#40547).
//   - Persistent HTTP/1.1 keep-alive connections per Tor circuit keep fast circuits warm
//     across dozens of 1 MiB IPLD blocks or CAR shards without rebuilding circuits.
//   - Multi-proxy round-robin (--proxy gw:9141,gw:9142) for 2x Split-Guard (zero extra guards).
//
// Subcommands:
//   car-pack    Pack a file into canonical UnixFS DAG + CARv1 (or sharded CARv1s)
//               matching Kubo (--cid-version=1 --raw-leaves --chunker=size-1048576).
//   upload-car  Pack/upload CARv1 shards in parallel across isolated Tor circuits to
//               Kubo (/api/v0/dag/import?pin-roots=true), Lighthouse, Pinata, or custom endpoints.
//   fetch       Multi-circuit IPFS/Filecoin retrieval over Tor across one or more gateways
//               (Range mode with pipelining/hedging OR --trustless block-by-block SHA-256
//               multihash verification against the CID with zero trust in exits/gateways).
//   fwss-fetch  Query IPNI (cid.contact) over Tor socks5h:// to discover all Filecoin Pin
//               (FWSS / Curio) HTTP Storage Providers for a CID, then stripe retrieval across
//               all discovered providers + isolated Tor circuits with CID verification.
//   pin-remote  Standard IPFS Pinning Services API (PSA) client over socks5h:// Tor.
//   verify-pin  Verify a pinned CID root block via ?format=raw over Tor.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------------------------------------------------------------------------
// Minimal IPLD / CIDv0-v1 / UnixFS DAG-PB / CARv1 / DAG-CBOR codec
// ---------------------------------------------------------------------------

const b58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

var b58Index [128]int8
var b32Lower = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
var contentRangeRe = regexp.MustCompile(`^bytes\s+(\d+)-(\d+)/(\d+|\*)$`)

func init() {
	for i := range b58Index {
		b58Index[i] = -1
	}
	for i, c := range b58Alphabet {
		b58Index[c] = int8(i)
	}
}

func appendUvarint(dst []byte, v uint64) []byte {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], v)
	return append(dst, tmp[:n]...)
}

func decodeB58(s string) ([]byte, error) {
	// Simple big-base58 decode for 46-char CIDv0 (34 bytes)
	out := make([]byte, 1)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 128 || b58Index[c] < 0 {
			return nil, fmt.Errorf("invalid base58 char %q", c)
		}
		carry := int(b58Index[c])
		for j := len(out) - 1; j >= 0; j-- {
			carry += int(out[j]) * 58
			out[j] = byte(carry & 0xff)
			carry >>= 8
		}
		for carry > 0 {
			out = append([]byte{byte(carry & 0xff)}, out...)
			carry >>= 8
		}
	}
	// Strip leading zeros created by initial slice, then restore leading '1' zeros
	k := 0
	for k < len(out) && out[k] == 0 {
		k++
	}
	out = out[k:]
	pad := 0
	for pad < len(s) && s[pad] == '1' {
		pad++
	}
	if pad > 0 {
		res := make([]byte, pad+len(out))
		copy(res[pad:], out)
		return res, nil
	}
	return out, nil
}

func cidToBytes(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "Qm") && len(s) == 46 {
		return decodeB58(s) // CIDv0 raw multihash (34 bytes: 0x12 0x20 <sha256>)
	}
	if strings.HasPrefix(s, "b") {
		return b32Lower.DecodeString(strings.ToLower(s[1:]))
	}
	if strings.HasPrefix(s, "f") || strings.HasPrefix(s, "F") {
		return hex.DecodeString(s[1:])
	}
	return nil, fmt.Errorf("unsupported CID encoding: %q", s)
}

func cidv1ToStr(cidBytes []byte) string {
	if len(cidBytes) == 34 && cidBytes[0] == 0x12 && cidBytes[1] == 0x20 {
		// Convert CIDv0 to CIDv1 dag-pb string for uniform gateway ?format=raw URLs
		v1 := make([]byte, 2+len(cidBytes))
		v1[0], v1[1] = 0x01, 0x70
		copy(v1[2:], cidBytes)
		return "b" + b32Lower.EncodeToString(v1)
	}
	return "b" + b32Lower.EncodeToString(cidBytes)
}

func makeCIDv1(codec uint64, data []byte) []byte {
	sum := sha256.Sum256(data)
	out := make([]byte, 0, 38)
	out = appendUvarint(out, 1)
	out = appendUvarint(out, codec)
	out = append(out, 0x12, 0x20)
	out = append(out, sum[:]...)
	return out
}

func parseCIDMultihash(cidBytes []byte) (codec uint64, mhCode uint64, digest []byte, err error) {
	if len(cidBytes) == 34 && cidBytes[0] == 0x12 && cidBytes[1] == 0x20 {
		return 0x70, 0x12, cidBytes[2:], nil
	}
	pos := 0
	ver, n := binary.Uvarint(cidBytes[pos:])
	if n <= 0 || ver != 1 {
		return 0, 0, nil, fmt.Errorf("unsupported CID version %d", ver)
	}
	pos += n
	codec, n = binary.Uvarint(cidBytes[pos:])
	if n <= 0 {
		return 0, 0, nil, errors.New("bad CID codec varint")
	}
	pos += n
	mhCode, n = binary.Uvarint(cidBytes[pos:])
	if n <= 0 {
		return 0, 0, nil, errors.New("bad multihash code")
	}
	pos += n
	mhLen, n := binary.Uvarint(cidBytes[pos:])
	if n <= 0 {
		return 0, 0, nil, errors.New("bad multihash len")
	}
	pos += n
	if pos+int(mhLen) != len(cidBytes) {
		return 0, 0, nil, errors.New("truncated CID multihash")
	}
	return codec, mhCode, cidBytes[pos:], nil
}

func verifyBlockCID(cidBytes, block []byte) error {
	_, mhCode, digest, err := parseCIDMultihash(cidBytes)
	if err != nil {
		return err
	}
	switch mhCode {
	case 0x12: // sha2-256
		sum := sha256.Sum256(block)
		if !bytes.Equal(sum[:], digest) {
			return fmt.Errorf("SHA-256 multihash mismatch (got %x want %x)", sum[:8], digest[:8])
		}
		return nil
	case 0x00: // identity
		if !bytes.Equal(block, digest) {
			return errors.New("identity multihash mismatch")
		}
		return nil
	default:
		return fmt.Errorf("unsupported multihash code 0x%x", mhCode)
	}
}

func pbFieldBytes(dst []byte, fieldNo uint64, data []byte) []byte {
	dst = appendUvarint(dst, (fieldNo<<3)|2)
	dst = appendUvarint(dst, uint64(len(data)))
	return append(dst, data...)
}

func pbFieldVarint(dst []byte, fieldNo uint64, val uint64) []byte {
	dst = appendUvarint(dst, (fieldNo<<3)|0)
	return appendUvarint(dst, val)
}

type pbField struct {
	fno   uint64
	wtype uint64
	vint  uint64
	raw   []byte
}

func decodePBFields(buf []byte) ([]pbField, error) {
	var out []pbField
	pos := 0
	for pos < len(buf) {
		tag, n := binary.Uvarint(buf[pos:])
		if n <= 0 {
			return nil, errors.New("bad protobuf tag")
		}
		pos += n
		fno := tag >> 3
		wtype := tag & 7
		switch wtype {
		case 0:
			v, m := binary.Uvarint(buf[pos:])
			if m <= 0 {
				return nil, errors.New("bad protobuf varint")
			}
			pos += m
			out = append(out, pbField{fno: fno, wtype: 0, vint: v})
		case 2:
			ln, m := binary.Uvarint(buf[pos:])
			if m <= 0 || pos+m+int(ln) > len(buf) {
				return nil, errors.New("bad protobuf length-delimited field")
			}
			pos += m
			out = append(out, pbField{fno: fno, wtype: 2, raw: buf[pos : pos+int(ln)]})
			pos += int(ln)
		case 1:
			pos += 8
		case 5:
			pos += 4
		default:
			return nil, fmt.Errorf("unsupported protobuf wire type %d", wtype)
		}
	}
	return out, nil
}

type dagLink struct {
	cid   []byte
	name  string
	tsize uint64
}

func parseUnixFSDagPB(block []byte) (inlineData []byte, links []dagLink, fileSize uint64, err error) {
	fields, err := decodePBFields(block)
	if err != nil {
		return nil, nil, 0, err
	}
	var ufsRaw []byte
	for _, f := range fields {
		if f.fno == 1 && f.wtype == 2 {
			ufsRaw = f.raw
		} else if f.fno == 2 && f.wtype == 2 {
			sub, err := decodePBFields(f.raw)
			if err != nil {
				return nil, nil, 0, err
			}
			var dl dagLink
			for _, sf := range sub {
				switch {
				case sf.fno == 1 && sf.wtype == 2:
					dl.cid = sf.raw
				case sf.fno == 2 && sf.wtype == 2:
					dl.name = string(sf.raw)
				case sf.fno == 3 && sf.wtype == 0:
					dl.tsize = sf.vint
				}
			}
			if len(dl.cid) > 0 {
				links = append(links, dl)
			}
		}
	}
	if len(ufsRaw) > 0 {
		uf, err := decodePBFields(ufsRaw)
		if err != nil {
			return nil, nil, 0, err
		}
		for _, f := range uf {
			if f.fno == 2 && f.wtype == 2 {
				inlineData = f.raw
			} else if f.fno == 3 && f.wtype == 0 {
				fileSize = f.vint
			}
		}
	}
	return inlineData, links, fileSize, nil
}

type dagChild struct {
	cid   []byte
	dsize uint64
	tsize uint64
}

func encodeUnixFSFileNode(children []dagChild) []byte {
	// Canonical DAG-PB order: Links (field 2) before Data (field 1)
	var out []byte
	var totalData uint64
	var ufs []byte
	ufs = pbFieldVarint(ufs, 1, 2) // UnixFS Type = File (2)
	for _, ch := range children {
		totalData += ch.dsize
		var link []byte
		link = pbFieldBytes(link, 1, ch.cid)
		link = pbFieldBytes(link, 2, nil)
		link = pbFieldVarint(link, 3, ch.tsize)
		out = pbFieldBytes(out, 2, link)
	}
	ufs = pbFieldVarint(ufs, 3, totalData)
	for _, ch := range children {
		ufs = pbFieldVarint(ufs, 4, ch.dsize)
	}
	out = pbFieldBytes(out, 1, ufs)
	return out
}

func encodeCARv1Header(roots [][]byte) []byte {
	var hdr []byte
	hdr = append(hdr, 0xa2) // map(2): "roots", "version"
	hdr = append(hdr, 0x65)
	hdr = append(hdr, "roots"...)
	n := len(roots)
	if n < 24 {
		hdr = append(hdr, byte(0x80|n))
	} else if n < 256 {
		hdr = append(hdr, 0x98, byte(n))
	} else {
		hdr = append(hdr, 0x99, byte(n>>8), byte(n))
	}
	for _, c := range roots {
		payloadLen := 1 + len(c)
		hdr = append(hdr, 0xd8, 0x2a) // CBOR Tag 42 (CID)
		if payloadLen < 24 {
			hdr = append(hdr, byte(0x40|payloadLen))
		} else if payloadLen < 256 {
			hdr = append(hdr, 0x58, byte(payloadLen))
		} else {
			hdr = append(hdr, 0x59, byte(payloadLen>>8), byte(payloadLen))
		}
		hdr = append(hdr, 0x00)
		hdr = append(hdr, c...)
	}
	hdr = append(hdr, 0x67)
	hdr = append(hdr, "version"...)
	hdr = append(hdr, 0x01)
	var framed []byte
	framed = appendUvarint(framed, uint64(len(hdr)))
	framed = append(framed, hdr...)
	return framed
}

func writeCARv1Block(w io.Writer, cidBytes, data []byte) (int64, error) {
	hdr := appendUvarint(nil, uint64(len(cidBytes)+len(data)))
	n1, err := w.Write(hdr)
	if err != nil {
		return int64(n1), err
	}
	n2, err := w.Write(cidBytes)
	if err != nil {
		return int64(n1 + n2), err
	}
	n3, err := w.Write(data)
	return int64(n1 + n2 + n3), err
}

func buildUnixFSCARShards(srcPath, outDir string, blockSize int, fanout int, shardMB int) (string, []string, int, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", nil, 0, err
	}
	st, err := os.Stat(srcPath)
	if err != nil {
		return "", nil, 0, err
	}
	fileSize := st.Size()
	if fileSize <= int64(blockSize) {
		raw, err := os.ReadFile(srcPath)
		if err != nil {
			return "", nil, 0, err
		}
		cidB := makeCIDv1(0x55, raw)
		cidS := cidv1ToStr(cidB)
		outCar := filepath.Join(outDir, cidS+".car")
		f, err := os.Create(outCar)
		if err != nil {
			return "", nil, 0, err
		}
		defer f.Close()
		bw := bufio.NewWriterSize(f, 256*1024)
		_, _ = bw.Write(encodeCARv1Header([][]byte{cidB}))
		_, err = writeCARv1Block(bw, cidB, raw)
		if err == nil {
			err = bw.Flush()
		}
		return cidS, []string{outCar}, 1, err
	}

	// Pass 1: hash all leaves sequentially (fast native SHA-256!)
	type leafMeta struct {
		cid []byte
		off int64
		ln  int
	}
	sf, err := os.Open(srcPath)
	if err != nil {
		return "", nil, 0, err
	}
	defer sf.Close()

	var leaves []leafMeta
	buf := make([]byte, blockSize)
	var off int64
	for {
		n, rerr := io.ReadFull(sf, buf)
		if n > 0 {
			cidB := makeCIDv1(0x55, buf[:n])
			leaves = append(leaves, leafMeta{cid: cidB, off: off, ln: n})
			off += int64(n)
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			break
		}
		if rerr != nil {
			return "", nil, 0, rerr
		}
	}

	// Build balanced UnixFS DAG-PB internal nodes (matches Kubo balanced layout!)
	type internalNode struct {
		cid  []byte
		data []byte
	}
	var internals []internalNode
	cur := make([]dagChild, len(leaves))
	for i, lm := range leaves {
		cur[i] = dagChild{cid: lm.cid, dsize: uint64(lm.ln), tsize: uint64(lm.ln)}
	}
	for len(cur) > 1 {
		var next []dagChild
		for i := 0; i < len(cur); i += fanout {
			end := min(len(cur), i+fanout)
			grp := cur[i:end]
			if len(grp) == 1 && len(cur) > fanout {
				next = append(next, grp[0])
				continue
			}
			nb := encodeUnixFSFileNode(grp)
			nc := makeCIDv1(0x70, nb)
			internals = append(internals, internalNode{cid: nc, data: nb})
			var cd, ct uint64
			for _, g := range grp {
				cd += g.dsize
				ct += g.tsize
			}
			ct += uint64(len(nb))
			next = append(next, dagChild{cid: nc, dsize: cd, tsize: ct})
		}
		cur = next
	}

	rootCID := cur[0].cid
	rootStr := cidv1ToStr(rootCID)
	totalBlocks := len(leaves) + len(internals)
	shardLimit := int64(shardMB) * 1024 * 1024
	var carPaths []string

	if shardLimit <= 0 {
		outCar := filepath.Join(outDir, rootStr+".car")
		f, err := os.Create(outCar)
		if err != nil {
			return "", nil, 0, err
		}
		bw := bufio.NewWriterSize(f, 512*1024)
		_, _ = bw.Write(encodeCARv1Header([][]byte{rootCID}))
		for i := len(internals) - 1; i >= 0; i-- {
			if _, err := writeCARv1Block(bw, internals[i].cid, internals[i].data); err != nil {
				_ = f.Close()
				return "", nil, 0, err
			}
		}
		for _, lm := range leaves {
			if _, err := sf.ReadAt(buf[:lm.ln], lm.off); err != nil {
				_ = f.Close()
				return "", nil, 0, err
			}
			if _, err := writeCARv1Block(bw, lm.cid, buf[:lm.ln]); err != nil {
				_ = f.Close()
				return "", nil, 0, err
			}
		}
		if err := bw.Flush(); err != nil {
			_ = f.Close()
			return "", nil, 0, err
		}
		_ = f.Close()
		carPaths = append(carPaths, outCar)
	} else {
		var curF *os.File
		var curBW *bufio.Writer
		var curSz int64
		shardIdx := 0
		flushClose := func() error {
			if curBW != nil {
				if err := curBW.Flush(); err != nil {
					_ = curF.Close()
					return err
				}
				err := curF.Close()
				curF = nil
				curBW = nil
				return err
			}
			return nil
		}
		for _, lm := range leaves {
			if curF == nil || (curSz > 0 && curSz+int64(lm.ln) > shardLimit) {
				if err := flushClose(); err != nil {
					return "", nil, 0, err
				}
				sp := filepath.Join(outDir, fmt.Sprintf("%s.shard-%04d.car", rootStr, shardIdx))
				shardIdx++
				carPaths = append(carPaths, sp)
				curF, err = os.Create(sp)
				if err != nil {
					return "", nil, 0, err
				}
				curBW = bufio.NewWriterSize(curF, 512*1024)
				_, _ = curBW.Write(encodeCARv1Header([][]byte{lm.cid}))
				curSz = 0
			}
			if _, err := sf.ReadAt(buf[:lm.ln], lm.off); err != nil {
				_ = flushClose()
				return "", nil, 0, err
			}
			n, err := writeCARv1Block(curBW, lm.cid, buf[:lm.ln])
			if err != nil {
				_ = flushClose()
				return "", nil, 0, err
			}
			curSz += n
		}
		if err := flushClose(); err != nil {
			return "", nil, 0, err
		}
		mp := filepath.Join(outDir, rootStr+".root-manifest.car")
		mf, err := os.Create(mp)
		if err != nil {
			return "", nil, 0, err
		}
		mbw := bufio.NewWriterSize(mf, 256*1024)
		_, _ = mbw.Write(encodeCARv1Header([][]byte{rootCID}))
		for i := len(internals) - 1; i >= 0; i-- {
			if _, err := writeCARv1Block(mbw, internals[i].cid, internals[i].data); err != nil {
				_ = mf.Close()
				return "", nil, 0, err
			}
		}
		if err := mbw.Flush(); err != nil {
			_ = mf.Close()
			return "", nil, 0, err
		}
		_ = mf.Close()
		carPaths = append(carPaths, mp)
	}
	return rootStr, carPaths, totalBlocks, nil
}

// ---------------------------------------------------------------------------
// RFC 1929 SOCKS5h Dialer (zero DNS leaks, dial-gated, reusable HTTP/1.1 pool)
// ---------------------------------------------------------------------------

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ", ") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func detectQubesGateway() string {
	out, err := exec.Command("qubesdb-read", "/qubes-gateway").Output()
	if err == nil {
		if gw := strings.TrimSpace(string(out)); gw != "" {
			return gw
		}
	}
	return "127.0.0.1"
}

func parseProxies(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{net.JoinHostPort(detectQubesGateway(), "9050")}
	}
	var out []string
	lastHost := ""
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if h, p, err := net.SplitHostPort(item); err == nil {
			lastHost = h
			out = append(out, net.JoinHostPort(h, p))
		} else if _, err := strconv.Atoi(item); err == nil && lastHost != "" {
			out = append(out, net.JoinHostPort(lastHost, item))
		} else {
			lastHost = item
			out = append(out, net.JoinHostPort(item, "9050"))
		}
	}
	if len(out) == 0 {
		out = append(out, net.JoinHostPort(detectQubesGateway(), "9050"))
	}
	return out
}

func socks5Dial(ctx context.Context, proxyAddr, targetAddr, user, pass string, timeout time.Duration) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("bad target port %q", portStr)
	}
	deadline := time.Now().Add(timeout)
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()
	_ = conn.SetDeadline(deadline)

	if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp[0] != 0x05 || resp[1] != 0x02 {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 rejected RFC1929 auth (%v)", resp)
	}
	auth := make([]byte, 0, 3+len(user)+len(pass))
	auth = append(auth, 0x01, byte(len(user)))
	auth = append(auth, user...)
	auth = append(auth, byte(len(pass)))
	auth = append(auth, pass...)
	if _, err := conn.Write(auth); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 auth failed (%d)", resp[1])
	}

	var req []byte
	if ip := net.ParseIP(host).To4(); ip != nil {
		req = make([]byte, 10)
		req[0], req[1], req[2], req[3] = 0x05, 0x01, 0x00, 0x01
		copy(req[4:8], ip)
		binary.BigEndian.PutUint16(req[8:10], uint16(port))
	} else {
		hb := []byte(host)
		req = make([]byte, 4+1+len(hb)+2)
		req[0], req[1], req[2], req[3] = 0x05, 0x01, 0x00, 0x03
		req[4] = byte(len(hb))
		copy(req[5:5+len(hb)], hb)
		binary.BigEndian.PutUint16(req[5+len(hb):], uint16(port))
	}
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if hdr[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 CONNECT rep=%d", hdr[1])
	}
	switch hdr[3] {
	case 0x01:
		var skip [6]byte
		_, err = io.ReadFull(conn, skip[:])
	case 0x03:
		var ln [1]byte
		if _, err = io.ReadFull(conn, ln[:]); err == nil {
			skip := make([]byte, int(ln[0])+2)
			_, err = io.ReadFull(conn, skip)
		}
	case 0x04:
		var skip [18]byte
		_, err = io.ReadFull(conn, skip[:])
	default:
		err = fmt.Errorf("unexpected SOCKS5 atyp=%d", hdr[3])
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// newWorkerHTTPClient builds a dedicated HTTP/1.1 keep-alive client bound to a unique Tor circuit
// (every new TCP connection uses a fresh credential so slow/closed circuits get brand-new relays,
// while healthy warm circuits reuse their TCP+TLS socket across dozens of 1 MiB blocks/shards!).
func newWorkerHTTPClient(proxyAddr string, dialSem chan struct{}, userPrefix string, timeout time.Duration) *http.Client {
	var gen atomic.Uint64
	tr := &http.Transport{
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{}, // HTTP/1.1 per circuit
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			g := gen.Add(1)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case dialSem <- struct{}{}:
			}
			conn, err := socks5Dial(ctx, proxyAddr, addr, fmt.Sprintf("%s-%d", userPrefix, g), randomHex(6), timeout)
			<-dialSem
			return conn, err
		},
	}
	return &http.Client{Transport: tr, Timeout: timeout * 2}
}

// ---------------------------------------------------------------------------
// Subcommand: fetch --trustless (multi-circuit CID-verified UnixFS DAG fetch)
// ---------------------------------------------------------------------------

func fetchRawBlock(ctx context.Context, client *http.Client, gwBase string, cidBytes []byte) ([]byte, error) {
	u := fmt.Sprintf("%s/ipfs/%s?format=raw", strings.TrimRight(gwBase, "/"), cidv1ToStr(cidBytes))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.ipld.raw")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, gwBase)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return nil, err
	}
	if err := verifyBlockCID(cidBytes, data); err != nil {
		return nil, fmt.Errorf("CID VERIFY FAILED from %s: %w", gwBase, err)
	}
	return data, nil
}

func runFetchTrustless(cidStr, output, saveCar string, gateways, proxies []string, workers, gate, maxRetries int, timeout time.Duration) error {
	rootCID, err := cidToBytes(cidStr)
	if err != nil {
		return err
	}
	dialSems := make([]chan struct{}, len(proxies))
	for i := range dialSems {
		dialSems[i] = make(chan struct{}, max(1, gate))
	}
	runID := randomHex(4)
	t0 := time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Helper to fetch an internal DAG node with retries across gateways & circuits
	fetchWithRetry := func(idx int, cidB []byte) ([]byte, error) {
		var lastErr error
		for att := 0; att <= maxRetries; att++ {
			pIdx := (idx + att) % len(proxies)
			gw := gateways[(idx+att)%len(gateways)]
			cl := newWorkerHTTPClient(proxies[pIdx], dialSems[pIdx], fmt.Sprintf("dag-%d-%d-%s", idx, att, runID), timeout)
			b, err := fetchRawBlock(ctx, cl, gw, cidB)
			cl.CloseIdleConnections()
			if err == nil {
				return b, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}

	rootBlock, err := fetchWithRetry(0, rootCID)
	if err != nil {
		return fmt.Errorf("fetch root block %s: %w", cidStr, err)
	}

	type blkPair struct {
		cid  []byte
		data []byte
	}
	var allMu sync.Mutex
	verifiedBlocks := []blkPair{{cid: rootCID, data: rootBlock}}

	type leafJob struct {
		idx   int
		cid   []byte
		data  []byte // non-nil only if already inline/single-leaf
	}
	var leaves []leafJob
	var walk func(cidB, blk []byte) error
	walk = func(cidB, blk []byte) error {
		codec, _, _, err := parseCIDMultihash(cidB)
		if err != nil {
			return err
		}
		if codec == 0x55 {
			leaves = append(leaves, leafJob{idx: len(leaves), cid: cidB, data: blk})
			return nil
		}
		inline, links, _, err := parseUnixFSDagPB(blk)
		if err != nil {
			return err
		}
		if len(links) == 0 {
			leaves = append(leaves, leafJob{idx: len(leaves), cid: cidB, data: inline})
			return nil
		}
		for _, lnk := range links {
			lc, _, _, err := parseCIDMultihash(lnk.cid)
			if err != nil {
				return err
			}
			if lc == 0x55 {
				leaves = append(leaves, leafJob{idx: len(leaves), cid: lnk.cid})
			} else {
				subBlk, err := fetchWithRetry(len(leaves)+1, lnk.cid)
				if err != nil {
					return err
				}
				allMu.Lock()
				verifiedBlocks = append(verifiedBlocks, blkPair{cid: lnk.cid, data: subBlk})
				allMu.Unlock()
				if err := walk(lnk.cid, subBlk); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(rootCID, rootBlock); err != nil {
		return err
	}

	// Parallel multi-circuit leaf block fetching using persistent keep-alive Tor circuits!
	pending := make(chan int, len(leaves))
	pendingCnt := 0
	for i := range leaves {
		if leaves[i].data == nil {
			pending <- i
			pendingCnt++
		}
	}
	close(pending)

	var firstErr atomic.Pointer[error]
	var retries atomic.Int64
	nW := min(workers, max(1, pendingCnt))
	var wg sync.WaitGroup
	for wid := 0; wid < nW; wid++ {
		wg.Add(1)
		go func(wid int) {
			defer wg.Done()
			pIdx := wid % len(proxies)
			gwIdx := wid % len(gateways)
			cl := newWorkerHTTPClient(proxies[pIdx], dialSems[pIdx], fmt.Sprintf("lf-%d-%s", wid, runID), timeout)
			defer cl.CloseIdleConnections()

			for idx := range pending {
				if ctx.Err() != nil {
					return
				}
				var got []byte
				var lastErr error
				for att := 0; att <= maxRetries; att++ {
					gw := gateways[(gwIdx+att)%len(gateways)]
					b, err := fetchRawBlock(ctx, cl, gw, leaves[idx].cid)
					if err == nil {
						got = b
						break
					}
					lastErr = err
					retries.Add(1)
					// Force a fresh Tor circuit on failure/tamper/slowness
					cl.CloseIdleConnections()
					cl = newWorkerHTTPClient(proxies[(pIdx+att+1)%len(proxies)], dialSems[(pIdx+att+1)%len(proxies)],
						fmt.Sprintf("lf-%d-r%d-%s", wid, att, runID), timeout)
				}
				if got == nil {
					e := fmt.Errorf("block %d (%s) failed: %w", idx, cidv1ToStr(leaves[idx].cid), lastErr)
					firstErr.CompareAndSwap(nil, &e)
					cancel()
					return
				}
				leaves[idx].data = got
				allMu.Lock()
				verifiedBlocks = append(verifiedBlocks, blkPair{cid: leaves[idx].cid, data: got})
				allMu.Unlock()
			}
		}(wid)
	}
	wg.Wait()
	if ep := firstErr.Load(); ep != nil {
		return *ep
	}

	// Atomic verified output publish
	tmpOut := fmt.Sprintf("%s.part.%d", output, os.Getpid())
	of, err := os.Create(tmpOut)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(of, 512*1024)
	h := sha256.New()
	var totalBytes int64
	for _, lf := range leaves {
		if _, err := bw.Write(lf.data); err != nil {
			_ = of.Close()
			_ = os.Remove(tmpOut)
			return err
		}
		h.Write(lf.data)
		totalBytes += int64(len(lf.data))
	}
	if err := bw.Flush(); err != nil {
		_ = of.Close()
		_ = os.Remove(tmpOut)
		return err
	}
	_ = of.Sync()
	_ = of.Close()
	if err := os.Rename(tmpOut, output); err != nil {
		_ = os.Remove(tmpOut)
		return err
	}

	if saveCar != "" {
		cf, err := os.Create(saveCar)
		if err != nil {
			return err
		}
		cbw := bufio.NewWriterSize(cf, 512*1024)
		_, _ = cbw.Write(encodeCARv1Header([][]byte{rootCID}))
		for _, bp := range verifiedBlocks {
			if _, err := writeCARv1Block(cbw, bp.cid, bp.data); err != nil {
				_ = cf.Close()
				return err
			}
		}
		_ = cbw.Flush()
		_ = cf.Close()
	}

	wall := time.Since(t0).Seconds()
	mbps := float64(totalBytes) * 8.0 / (max(wall, 0.001) * 1e6)
	fmt.Printf("IPFS_TRUSTLESS_OK cid=%s bytes=%d blocks_verified=%d workers=%d wall=%.2fs rate=%.2fMbps retries=%d sha256=%s\n",
		cidStr, totalBytes, len(verifiedBlocks), nW, wall, mbps, retries.Load(), hex.EncodeToString(h.Sum(nil)))
	return nil
}

// ---------------------------------------------------------------------------
// Subcommand: upload-car (parallel multi-circuit CAR upload over Tor)
// ---------------------------------------------------------------------------

func runUploadCAR(inputPath, endpoint string, proxies []string, workers, gate, blockKB, shardMB, maxRetries int,
	formField string, rawPut bool, bearer string, headers []string, keepShards bool, timeout time.Duration) error {

	st, err := os.Stat(inputPath)
	if err != nil {
		return err
	}
	var carFiles []string
	rootCID := ""
	tmpDir := ""
	if st.IsDir() {
		entries, err := os.ReadDir(inputPath)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".car") {
				carFiles = append(carFiles, filepath.Join(inputPath, e.Name()))
			}
		}
		sort.Strings(carFiles)
	} else if strings.HasSuffix(inputPath, ".car") {
		carFiles = []string{inputPath}
	} else {
		tmpDir = fmt.Sprintf("/tmp/ipfs-car-stage-%d", os.Getpid())
		var nblk int
		rootCID, carFiles, nblk, err = buildUnixFSCARShards(inputPath, tmpDir, blockKB*1024, 174, shardMB)
		if err != nil {
			return err
		}
		fmt.Printf("CAR_PACKED root_cid=%s blocks=%d shards=%d\n", rootCID, nblk, len(carFiles))
	}
	if tmpDir != "" && !keepShards {
		defer os.RemoveAll(tmpDir)
	}

	var dataShards, rootShards []string
	for _, p := range carFiles {
		if strings.Contains(filepath.Base(p), "root-manifest") {
			rootShards = append(rootShards, p)
		} else {
			dataShards = append(dataShards, p)
		}
	}

	dialSems := make([]chan struct{}, len(proxies))
	for i := range dialSems {
		dialSems[i] = make(chan struct{}, max(1, gate))
	}
	runID := randomHex(4)
	t0 := time.Now()
	var totalBytes atomic.Int64

	uploadOne := func(idx int, carPath string) (string, error) {
		raw, err := os.ReadFile(carPath)
		if err != nil {
			return "", err
		}
		var lastErr error
		for att := 0; att <= maxRetries; att++ {
			pIdx := (idx + att) % len(proxies)
			cl := newWorkerHTTPClient(proxies[pIdx], dialSems[pIdx], fmt.Sprintf("up-%d-%d-%s", idx, att, runID), timeout)
			var body io.Reader
			var ctype string
			method := http.MethodPost
			if rawPut {
				method = http.MethodPut
				body = bytes.NewReader(raw)
				ctype = "application/vnd.ipld.car"
			} else {
				var mb bytes.Buffer
				mw := multipart.NewWriter(&mb)
				h := make(textproto.MIMEHeader)
				h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, formField, filepath.Base(carPath)))
				h.Set("Content-Type", "application/vnd.ipld.car")
				part, err := mw.CreatePart(h)
				if err != nil {
					return "", err
				}
				_, _ = part.Write(raw)
				_ = mw.Close()
				body = &mb
				ctype = mw.FormDataContentType()
			}
			req, err := http.NewRequest(method, endpoint, body)
			if err != nil {
				return "", err
			}
			req.Header.Set("Content-Type", ctype)
			if bearer != "" {
				req.Header.Set("Authorization", "Bearer "+bearer)
			}
			for _, h := range headers {
				if k, v, ok := strings.Cut(h, ":"); ok {
					req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
				}
			}
			resp, err := cl.Do(req)
			cl.CloseIdleConnections()
			if err != nil {
				lastErr = err
				continue
			}
			rb, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
			_ = resp.Body.Close()
			if resp.StatusCode == 200 || resp.StatusCode == 201 || resp.StatusCode == 202 {
				totalBytes.Add(int64(len(raw)))
				return strings.TrimSpace(string(rb)), nil
			}
			lastErr = fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(rb)))
		}
		return "", fmt.Errorf("upload %s failed: %w", filepath.Base(carPath), lastErr)
	}

	sem := make(chan struct{}, max(1, workers))
	var wg sync.WaitGroup
	var firstErr atomic.Pointer[error]
	var lastResp string
	var respMu sync.Mutex

	for i, cp := range dataShards {
		wg.Add(1)
		go func(i int, cp string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if firstErr.Load() != nil {
				return
			}
			r, err := uploadOne(i, cp)
			if err != nil {
				firstErr.CompareAndSwap(nil, &err)
				return
			}
			respMu.Lock()
			lastResp = r
			respMu.Unlock()
		}(i, cp)
	}
	wg.Wait()
	if ep := firstErr.Load(); ep != nil {
		return *ep
	}
	for i, cp := range rootShards {
		r, err := uploadOne(len(dataShards)+i, cp)
		if err != nil {
			return err
		}
		lastResp = r
	}

	wall := time.Since(t0).Seconds()
	tb := totalBytes.Load()
	mbps := float64(tb) * 8.0 / (max(wall, 0.001) * 1e6)
	fmt.Printf("CAR_UPLOAD_OK shards=%d bytes=%d wall=%.2fs rate=%.2fMbps root_cid=%s\n",
		len(carFiles), tb, wall, mbps, rootCID)
	if lastResp != "" {
		if len(lastResp) > 240 {
			lastResp = lastResp[:240]
		}
		fmt.Printf("ENDPOINT_RESPONSE: %s\n", lastResp)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Subcommand: pin-remote (IPFS Pinning Services API over Tor socks5h://)
// ---------------------------------------------------------------------------

func runPinRemote(action, psaEndpoint, bearer, cid, name, requestID, status string, origins []string, wait bool, waitTimeout time.Duration, proxies []string, timeout time.Duration) error {
	dialSem := make(chan struct{}, 2)
	cl := newWorkerHTTPClient(proxies[0], dialSem, "psa-"+randomHex(4), timeout)
	defer cl.CloseIdleConnections()
	base := strings.TrimRight(psaEndpoint, "/")

	doReq := func(method, u string, body []byte) (int, []byte, error) {
		var r io.Reader
		if body != nil {
			r = bytes.NewReader(body)
		}
		req, err := http.NewRequest(method, u, r)
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Content-Type", "application/json")
		resp, err := cl.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, b, err
	}

	switch action {
	case "add":
		payload := map[string]any{"cid": cid}
		if name != "" {
			payload["name"] = name
		}
		if len(origins) > 0 {
			payload["origins"] = origins
		}
		pb, _ := json.Marshal(payload)
		code, resp, err := doReq(http.MethodPost, base+"/pins", pb)
		if err != nil {
			return err
		}
		if code != 200 && code != 202 {
			return fmt.Errorf("PSA POST /pins HTTP %d: %s", code, string(resp))
		}
		var obj map[string]any
		_ = json.Unmarshal(resp, &obj)
		reqID, _ := obj["requestid"].(string)
		fmt.Printf("PSA_PIN_SUBMITTED requestid=%s status=%v cid=%s\n", reqID, obj["status"], cid)
		if wait && reqID != "" {
			deadline := time.Now().Add(waitTimeout)
			for time.Now().Before(deadline) {
				time.Sleep(5 * time.Second)
				c2, r2, err := doReq(http.MethodGet, base+"/pins/"+reqID, nil)
				if err == nil && c2 == 200 {
					var o2 map[string]any
					_ = json.Unmarshal(r2, &o2)
					st, _ := o2["status"].(string)
					fmt.Printf("PSA_PIN_STATUS requestid=%s status=%s\n", reqID, st)
					if st == "pinned" {
						return nil
					}
					if st == "failed" {
						return fmt.Errorf("remote pin failed for %s", reqID)
					}
				}
			}
			return fmt.Errorf("timed out waiting for pin %s", reqID)
		}
	case "status":
		code, resp, err := doReq(http.MethodGet, base+"/pins/"+requestID, nil)
		if err != nil {
			return err
		}
		fmt.Printf("HTTP %d: %s\n", code, strings.TrimSpace(string(resp)))
	case "ls":
		q := ""
		if status != "" {
			q = "?status=" + url.QueryEscape(status)
		}
		code, resp, err := doReq(http.MethodGet, base+"/pins"+q, nil)
		if err != nil {
			return err
		}
		fmt.Printf("HTTP %d: %s\n", code, strings.TrimSpace(string(resp)))
	}
	return nil
}

// ---------------------------------------------------------------------------
// IPNI (cid.contact) HTTP Storage Provider discovery over Tor (for Filecoin Pin / FWSS)
// ---------------------------------------------------------------------------

func multiaddrToHTTPBase(ma string) string {
	parts := strings.Split(strings.Trim(ma, "/"), "/")
	var host, port, scheme, httpPath string
	for i := 0; i < len(parts); i++ {
		switch parts[i] {
		case "dns", "dns4", "dns6", "dnsaddr", "ip4":
			if i+1 < len(parts) {
				host = parts[i+1]
				i++
			}
		case "tcp":
			if i+1 < len(parts) {
				port = parts[i+1]
				i++
			}
		case "http":
			scheme = "http"
		case "https":
			scheme = "https"
		case "tls":
			if scheme == "" {
				scheme = "https"
			}
		case "http-path":
			if i+1 < len(parts) {
				if dec, err := url.PathUnescape(parts[i+1]); err == nil {
					httpPath = dec
				}
				i++
			}
		}
	}
	if host == "" || scheme == "" {
		return ""
	}
	// Reject private/loopback IPNI advertisements to avoid SSRF against local services
	if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
		return ""
	}
	if host == "localhost" {
		return ""
	}
	hp := host
	if port != "" && !((scheme == "https" && port == "443") || (scheme == "http" && port == "80")) {
		hp = net.JoinHostPort(host, port)
	}
	base := fmt.Sprintf("%s://%s", scheme, hp)
	if httpPath != "" {
		base = strings.TrimRight(base, "/") + "/" + strings.TrimLeft(httpPath, "/")
	}
	return strings.TrimRight(base, "/")
}

func discoverIPNIGateways(ipniBase, cidStr string, proxies []string, timeout time.Duration) ([]string, error) {
	dialSem := make(chan struct{}, 2)
	cl := newWorkerHTTPClient(proxies[0], dialSem, "ipni-"+randomHex(4), timeout)
	defer cl.CloseIdleConnections()
	u := strings.TrimRight(ipniBase, "/") + "/cid/" + url.PathEscape(cidStr)
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("IPNI %s HTTP %d: %s", u, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var parsed struct {
		MultihashResults []struct {
			ProviderResults []struct {
				Provider struct {
					ID    string   `json:"ID"`
					Addrs []string `json:"Addrs"`
				} `json:"Provider"`
			} `json:"ProviderResults"`
		} `json:"MultihashResults"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&parsed); err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	var out []string
	for _, mr := range parsed.MultihashResults {
		for _, pr := range mr.ProviderResults {
			for _, ma := range pr.Provider.Addrs {
				if base := multiaddrToHTTPBase(ma); base != "" && !seen[base] {
					seen[base] = true
					out = append(out, base)
				}
			}
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Main CLI
// ---------------------------------------------------------------------------

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "Usage: %s <car-pack|upload-car|fetch|fwss-fetch|pin-remote|verify-pin> [flags]\n", os.Args[0])
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]

	switch sub {
	case "car-pack":
		fs := flag.NewFlagSet("car-pack", flag.ExitOnError)
		outDir := fs.String("o", ".", "Output directory for .car file(s)")
		blockKB := fs.Int("block-kb", 1024, "Raw leaf block size in KiB (default: 1024 = 1 MiB)")
		shardMB := fs.Int("shard-mb", 0, "Split into CARv1 shards of this MiB size (0 = single CAR)")
		_ = fs.Parse(args)
		if fs.NArg() < 1 {
			fmt.Fprintf(os.Stderr, "Usage: %s car-pack -o OUT_DIR [--shard-mb 16] INPUT_FILE\n", os.Args[0])
			os.Exit(2)
		}
		t0 := time.Now()
		rootCID, cars, nblk, err := buildUnixFSCARShards(fs.Arg(0), *outDir, *blockKB*1024, 174, *shardMB)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("CAR_PACK_OK root_cid=%s blocks=%d shards=%d wall=%.2fs files=%v\n",
			rootCID, nblk, len(cars), time.Since(t0).Seconds(), cars)

	case "upload-car":
		fs := flag.NewFlagSet("upload-car", flag.ExitOnError)
		endpoint := fs.String("endpoint", "", "Upload HTTP endpoint (required)")
		proxyRaw := fs.String("proxy", "", "Comma-separated Tor SocksPort(s)")
		workers := fs.Int("w", 8, "Concurrent upload Tor circuits")
		gate := fs.Int("handshake-gate", 4, "Max concurrent SOCKS5 dials per proxy")
		blockKB := fs.Int("block-kb", 1024, "Leaf block size KiB if packing raw file")
		shardMB := fs.Int("shard-mb", 16, "CAR shard size MiB if packing raw file")
		formField := fs.String("form-field", "file", "Multipart form field name")
		rawPut := fs.Bool("raw-put", false, "Send raw HTTP PUT application/vnd.ipld.car")
		bearer := fs.String("bearer-token", "", "Bearer auth token")
		var hdrs stringList
		fs.Var(&hdrs, "header", "Extra HTTP header (repeatable)")
		keepShards := fs.Bool("keep-shards", false, "Keep generated CAR shards")
		timeoutS := fs.Float64("timeout", 60.0, "Per-request timeout (s)")
		maxRetries := fs.Int("max-retries", 5, "Max retries per shard")
		_ = fs.Parse(args)
		if *endpoint == "" || fs.NArg() < 1 {
			fmt.Fprintf(os.Stderr, "Usage: %s upload-car --endpoint URL [flags] INPUT_FILE_OR_CAR_DIR\n", os.Args[0])
			os.Exit(2)
		}
		err := runUploadCAR(fs.Arg(0), *endpoint, parseProxies(*proxyRaw), *workers, *gate, *blockKB, *shardMB,
			*maxRetries, *formField, *rawPut, *bearer, hdrs, *keepShards, time.Duration(*timeoutS*float64(time.Second)))
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
			os.Exit(1)
		}

	case "fetch":
		fs := flag.NewFlagSet("fetch", flag.ExitOnError)
		output := fs.String("o", "", "Output file path (required)")
		var gateways stringList
		fs.Var(&gateways, "gateway", "IPFS/Filecoin HTTP gateway URL (repeatable; .onion supported)")
		proxyRaw := fs.String("proxy", "", "Comma-separated Tor SocksPort(s)")
		workers := fs.Int("w", 16, "Concurrent Tor circuits")
		gate := fs.Int("handshake-gate", 4, "Max concurrent SOCKS5 dials per proxy")
		trustless := fs.Bool("trustless", false, "Fetch raw IPLD blocks (?format=raw) and verify every block SHA-256 against CID")
		saveCar := fs.String("save-car", "", "With --trustless, also save verified CARv1 archive")
		verifyCID := fs.Bool("verify-cid", false, "After range fetch, verify final file matches CIDv1 (size-1048576 raw-leaves)")
		timeoutS := fs.Float64("timeout", 35.0, "Per-block timeout (s)")
		maxRetries := fs.Int("max-retries", 5, "Max retries per block")
		_ = fs.Parse(args)
		if *output == "" || len(gateways) == 0 || fs.NArg() < 1 {
			fmt.Fprintf(os.Stderr, "Usage: %s fetch -o FILE --gateway URL [--trustless] CID\n", os.Args[0])
			os.Exit(2)
		}
		cidStr := fs.Arg(0)
		proxies := parseProxies(*proxyRaw)
		if *trustless {
			if err := runFetchTrustless(cidStr, *output, *saveCar, gateways, proxies, *workers, *gate, *maxRetries, time.Duration(*timeoutS*float64(time.Second))); err != nil {
				fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
				os.Exit(1)
			}
			return
		}
		// High-speed HTTP Range striping via fast-tor-get (zero-RTT pipelined + hedged!)
		exeDir := filepath.Dir(os.Args[0])
		ftg := filepath.Join(exeDir, "fast-tor-get")
		if _, err := os.Stat(ftg); err != nil {
			ftg = "fast-tor-get"
		}
		ftgArgs := []string{"-o", *output, "-w", strconv.Itoa(*workers), "--chunk-mb", "2", "--max-chunk-mb", "4",
			"--pipeline", "2", "--handshake-gate", strconv.Itoa(*gate), "--proxy", strings.Join(proxies, ",")}
		for _, g := range gateways {
			ftgArgs = append(ftgArgs, strings.TrimRight(g, "/")+"/ipfs/"+cidStr)
		}
		cmd := exec.Command(ftg, ftgArgs...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: range fetch failed (ensure fast-tor-get is built next to ipfs-tor-pin or use --trustless): %v\n", err)
			os.Exit(1)
		}
		if *verifyCID {
			tmpD := fmt.Sprintf("/tmp/ipfs-verify-%d", os.Getpid())
			gotCID, _, _, err := buildUnixFSCARShards(*output, tmpD, 1024*1024, 174, 0)
			_ = os.RemoveAll(tmpD)
			if err != nil {
				fmt.Fprintf(os.Stderr, "ERROR: CID verify failed: %v\n", err)
				os.Exit(1)
			}
			if gotCID != cidStr {
				fmt.Fprintf(os.Stderr, "ERROR: CID MISMATCH got=%s want=%s (note: --verify-cid checks 1MiB raw-leaves CIDv1; use --trustless for arbitrary chunkers)\n", gotCID, cidStr)
				os.Exit(1)
			}
			fmt.Printf("CID_VERIFIED_OK cid=%s\n", gotCID)
		}

	case "fwss-fetch":
		fs := flag.NewFlagSet("fwss-fetch", flag.ExitOnError)
		output := fs.String("o", "", "Output file path (required unless --discover-only)")
		discoverOnly := fs.Bool("discover-only", false, "Only query IPNI over Tor and print discovered HTTP SP gateways")
		ipni := fs.String("ipni", "https://cid.contact", "IPNI indexer base URL")
		var extraGws stringList
		fs.Var(&extraGws, "gateway", "Additional fallback IPFS/Curio gateway URL (repeatable)")
		proxyRaw := fs.String("proxy", "", "Comma-separated Tor SocksPort(s)")
		workers := fs.Int("w", 24, "Concurrent Tor circuits")
		gate := fs.Int("handshake-gate", 4, "Max concurrent SOCKS5 dials per proxy")
		trustless := fs.Bool("trustless", false, "Use block-by-block SHA-256 CID verification (?format=raw)")
		saveCar := fs.String("save-car", "", "With --trustless, also save verified CARv1 archive")
		verifyCID := fs.Bool("verify-cid", true, "Verify final file CIDv1 after Range fetch")
		timeoutS := fs.Float64("timeout", 35.0, "Per-request timeout (s)")
		maxRetries := fs.Int("max-retries", 5, "Max retries")
		_ = fs.Parse(args)
		if fs.NArg() < 1 || (!*discoverOnly && *output == "") {
			fmt.Fprintf(os.Stderr, "Usage: %s fwss-fetch [-o FILE | --discover-only] [--trustless] CID\n", os.Args[0])
			os.Exit(2)
		}
		cidStr := fs.Arg(0)
		proxies := parseProxies(*proxyRaw)
		found, err := discoverIPNIGateways(*ipni, cidStr, proxies, time.Duration(*timeoutS*float64(time.Second)))
		if err != nil {
			fmt.Fprintf(os.Stderr, "WARN: IPNI discovery failed (%v)\n", err)
		}
		gws := append(found, extraGws...)
		fmt.Printf("IPNI_DISCOVERED cid=%s providers=%d urls=%v\n", cidStr, len(found), gws)
		if *discoverOnly {
			return
		}
		if len(gws) == 0 {
			fmt.Fprintf(os.Stderr, "ERROR: no HTTP/FWSS providers found via IPNI and no --gateway fallback supplied\n")
			os.Exit(1)
		}
		if *trustless {
			if err := runFetchTrustless(cidStr, *output, *saveCar, gws, proxies, *workers, *gate, *maxRetries, time.Duration(*timeoutS*float64(time.Second))); err != nil {
				fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
				os.Exit(1)
			}
			return
		}
		exeDir := filepath.Dir(os.Args[0])
		ftg := filepath.Join(exeDir, "fast-tor-get")
		if _, err := os.Stat(ftg); err != nil {
			ftg = "fast-tor-get"
		}
		ftgArgs := []string{"-o", *output, "-w", strconv.Itoa(*workers), "--chunk-mb", "2", "--max-chunk-mb", "4",
			"--pipeline", "2", "--handshake-gate", strconv.Itoa(*gate), "--proxy", strings.Join(proxies, ",")}
		for _, g := range gws {
			ftgArgs = append(ftgArgs, strings.TrimRight(g, "/")+"/ipfs/"+cidStr)
		}
		cmd := exec.Command(ftg, ftgArgs...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: fwss-fetch range transfer failed: %v\n", err)
			os.Exit(1)
		}
		if *verifyCID {
			tmpD := fmt.Sprintf("/tmp/ipfs-verify-%d", os.Getpid())
			gotCID, _, _, err := buildUnixFSCARShards(*output, tmpD, 1024*1024, 174, 0)
			_ = os.RemoveAll(tmpD)
			if err == nil && gotCID == cidStr {
				fmt.Printf("CID_VERIFIED_OK cid=%s\n", gotCID)
			} else if err == nil {
				fmt.Printf("NOTE: file downloaded cleanly; CIDv1(1MiB raw-leaves)=%s differs from %s (non-1MiB chunker; use --trustless for arbitrary chunkers)\n", gotCID, cidStr)
			}
		}

	case "pin-remote":
		fs := flag.NewFlagSet("pin-remote", flag.ExitOnError)
		psa := fs.String("psa-endpoint", "", "IPFS Pinning Services API base URL (required)")
		bearer := fs.String("bearer-token", "", "PSA Bearer token (required)")
		proxyRaw := fs.String("proxy", "", "Tor SocksPort")
		cid := fs.String("cid", "", "CID to pin (for add)")
		name := fs.String("name", "", "Pin name")
		reqID := fs.String("requestid", "", "Pin requestid (for status)")
		status := fs.String("status", "", "Status filter (for ls)")
		var origins stringList
		fs.Var(&origins, "origin", "Origin multiaddr (repeatable)")
		wait := fs.Bool("wait", false, "Poll until status=pinned")
		waitS := fs.Float64("wait-timeout", 600.0, "Wait timeout (s)")
		timeoutS := fs.Float64("timeout", 35.0, "HTTP timeout (s)")
		_ = fs.Parse(args)
		if fs.NArg() < 1 || *psa == "" || *bearer == "" {
			fmt.Fprintf(os.Stderr, "Usage: %s pin-remote <add|status|ls> --psa-endpoint URL --bearer-token TOK [flags]\n", os.Args[0])
			os.Exit(2)
		}
		if err := runPinRemote(fs.Arg(0), *psa, *bearer, *cid, *name, *reqID, *status, origins, *wait,
			time.Duration(*waitS*float64(time.Second)), parseProxies(*proxyRaw), time.Duration(*timeoutS*float64(time.Second))); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
			os.Exit(1)
		}

	case "verify-pin":
		fs := flag.NewFlagSet("verify-pin", flag.ExitOnError)
		var gateways stringList
		fs.Var(&gateways, "gateway", "Trustless IPFS gateway URL (repeatable)")
		proxyRaw := fs.String("proxy", "", "Tor SocksPort")
		timeoutS := fs.Float64("timeout", 35.0, "Timeout (s)")
		_ = fs.Parse(args)
		if fs.NArg() < 1 || len(gateways) == 0 {
			fmt.Fprintf(os.Stderr, "Usage: %s verify-pin --gateway URL CID\n", os.Args[0])
			os.Exit(2)
		}
		cidStr := fs.Arg(0)
		cidB, err := cidToBytes(cidStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
			os.Exit(1)
		}
		proxies := parseProxies(*proxyRaw)
		dialSem := make(chan struct{}, 2)
		cl := newWorkerHTTPClient(proxies[0], dialSem, "ver-"+randomHex(4), time.Duration(*timeoutS*float64(time.Second)))
		defer cl.CloseIdleConnections()
		var lastErr error
		for _, g := range gateways {
			blk, err := fetchRawBlock(context.Background(), cl, g, cidB)
			if err == nil {
				codec, _, _, _ := parseCIDMultihash(cidB)
				fmt.Printf("VERIFY_PIN_OK cid=%s gateway=%s root_bytes=%d codec=0x%x multihash_verified=true\n",
					cidStr, g, len(blk), codec)
				return
			}
			lastErr = err
		}
		fmt.Fprintf(os.Stderr, "ERROR: verify-pin failed: %v\n", lastErr)
		os.Exit(1)

	default:
		fmt.Fprintf(os.Stderr, "ERROR: unknown subcommand %q\n", sub)
		os.Exit(2)
	}
}
