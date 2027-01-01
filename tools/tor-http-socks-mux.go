// High-throughput Go HTTP CONNECT + SOCKS5 multiplexer with RFC 1929 Tor stream isolation.
//
// Zero external dependencies (Go 1.21+ stdlib). Build:
//   CGO_ENABLED=0 go build -o tor-http-socks-mux tools/tor-http-socks-mux.go
//
// Why this exists for Filecoin Pin (FWSS / synapse-sdk / Node.js), Kubo, rclone, and curl:
//   - Node.js fetch() (undici EnvHttpProxyAgent) supports ONLY HTTP CONNECT proxies
//     (HTTP_PROXY=http://127.0.0.1:9156), NOT socks5h://. Without an HTTP CONNECT frontend,
//     filecoin-pin bypasses ALL_PROXY=socks5h:// and falls back to TransPort :9040 + DNSPort :5300.
//   - Converts both HTTP CONNECT (:9156) and SOCKS5 (:9155) into RFC 1929 user:pw isolated
//     SOCKS5h (ATYP=0x03 remote DNS) dials against sys-whonix — zero UDP DNS leaks.
//   - Enforces --max-concurrent-dials 4 per upstream Tor daemon to prevent tpo/core/tor#40547.
//   - Supports comma-separated 2x Split-Guard upstreams (--upstream gw:9141,gw:9142) with zero
//     extra Entry Guards.
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type muxConfig struct {
	upstreams   []string
	dialSems    []chan struct{}
	mode        string // per-conn | pool | host
	poolSize    uint64
	runID       string
	dialTimeout time.Duration
	seq         atomic.Uint64
	active      atomic.Int64
	total       atomic.Int64
}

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

func parseUpstreams(raw string) []string {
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

func (m *muxConfig) nextCreds(targetHost string) (int, string, string) {
	n := m.seq.Add(1)
	uIdx := int((n - 1) % uint64(len(m.upstreams)))
	switch m.mode {
	case "pool":
		slot := (n - 1) % max(uint64(1), m.poolSize)
		return uIdx, fmt.Sprintf("pool%d-%s", slot, m.runID), m.runID
	case "host":
		clean := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
				return r
			}
			return '_'
		}, targetHost)
		if len(clean) > 60 {
			clean = clean[:60]
		}
		return uIdx, fmt.Sprintf("h-%s-%s", clean, m.runID), m.runID
	default: // per-conn
		return uIdx, fmt.Sprintf("c%d-%s", n, m.runID), randomHex(6)
	}
}

func (m *muxConfig) dialUpstreamSOCKS5(targetHost string, targetPort int) (net.Conn, error) {
	uIdx, user, pass := m.nextCreds(targetHost)
	upAddr := m.upstreams[uIdx]

	m.dialSems[uIdx] <- struct{}{}
	defer func() { <-m.dialSems[uIdx] }()

	deadline := time.Now().Add(m.dialTimeout)
	conn, err := net.DialTimeout("tcp", upAddr, m.dialTimeout)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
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
		return nil, fmt.Errorf("upstream %s rejected RFC1929 auth", upAddr)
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
		return nil, fmt.Errorf("upstream %s auth failed", upAddr)
	}

	var req []byte
	if ip4 := net.ParseIP(targetHost).To4(); ip4 != nil {
		req = make([]byte, 10)
		req[0], req[1], req[2], req[3] = 0x05, 0x01, 0x00, 0x01
		copy(req[4:8], ip4)
		binary.BigEndian.PutUint16(req[8:10], uint16(targetPort))
	} else {
		hb := []byte(targetHost)
		req = make([]byte, 4+1+len(hb)+2)
		req[0], req[1], req[2], req[3] = 0x05, 0x01, 0x00, 0x03
		req[4] = byte(len(hb))
		copy(req[5:5+len(hb)], hb)
		binary.BigEndian.PutUint16(req[5+len(hb):], uint16(targetPort))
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
		err = fmt.Errorf("unexpected ATYP %d", hdr[3])
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func spliceBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, 128*1024)
		_, _ = io.CopyBuffer(dst, src, buf)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
}

// ---------------------------------------------------------------------------
// HTTP CONNECT + Plain HTTP Proxy Listener (for Node.js / filecoin-pin / FWSS)
// ---------------------------------------------------------------------------

func (m *muxConfig) handleHTTPClient(client net.Conn) {
	m.active.Add(1)
	m.total.Add(1)
	defer func() {
		m.active.Add(-1)
		_ = client.Close()
	}()
	if tc, ok := client.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	br := bufio.NewReaderSize(client, 64*1024)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	if req.Method == http.MethodConnect {
		host, portStr, err := net.SplitHostPort(req.Host)
		if err != nil {
			host = req.Host
			portStr = "443"
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\n\r\n")
			return
		}
		up, err := m.dialUpstreamSOCKS5(host, port)
		if err != nil {
			_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		defer up.Close()
		_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
		// Flush any buffered client bytes before full-duplex splice
		if br.Buffered() > 0 {
			peeked, _ := br.Peek(br.Buffered())
			_, _ = up.Write(peeked)
			_, _ = br.Discard(len(peeked))
		}
		spliceBidirectional(client, up)
		return
	}

	// Plain HTTP proxy request (e.g. http://example.onion/... via HTTP_PROXY)
	targetHost := req.URL.Hostname()
	if targetHost == "" {
		targetHost, _, _ = net.SplitHostPort(req.Host)
		if targetHost == "" {
			targetHost = req.Host
		}
	}
	port := 80
	if ps := req.URL.Port(); ps != "" {
		if p, err := strconv.Atoi(ps); err == nil {
			port = p
		}
	} else if _, ps, err := net.SplitHostPort(req.Host); err == nil {
		if p, err := strconv.Atoi(ps); err == nil {
			port = p
		}
	}
	up, err := m.dialUpstreamSOCKS5(targetHost, port)
	if err != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer up.Close()
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	if err := req.Write(up); err != nil {
		return
	}
	spliceBidirectional(client, up)
}

// ---------------------------------------------------------------------------
// Local SOCKS5 Listener (accepts no-auth 0x00 or RFC 1929 0x02, isolates upstream)
// ---------------------------------------------------------------------------

func (m *muxConfig) handleSOCKS5Client(client net.Conn) {
	m.active.Add(1)
	m.total.Add(1)
	defer func() {
		m.active.Add(-1)
		_ = client.Close()
	}()
	if tc, ok := client.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))
	var hdr [2]byte
	if _, err := io.ReadFull(client, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	chosen := byte(0x00)
	hasNoAuth := false
	hasUserPass := false
	for _, mt := range methods {
		if mt == 0x00 {
			hasNoAuth = true
		} else if mt == 0x02 {
			hasUserPass = true
		}
	}
	if hasNoAuth {
		chosen = 0x00
	} else if hasUserPass {
		chosen = 0x02
	} else {
		_, _ = client.Write([]byte{0x05, 0xff})
		return
	}
	if _, err := client.Write([]byte{0x05, chosen}); err != nil {
		return
	}
	if chosen == 0x02 {
		var vh [2]byte
		if _, err := io.ReadFull(client, vh[:]); err != nil {
			return
		}
		if _, err := io.ReadFull(client, make([]byte, vh[1])); err != nil {
			return
		}
		var pl [1]byte
		if _, err := io.ReadFull(client, pl[:]); err != nil {
			return
		}
		if _, err := io.ReadFull(client, make([]byte, pl[0])); err != nil {
			return
		}
		if _, err := client.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(client, reqHdr[:]); err != nil || reqHdr[0] != 0x05 || reqHdr[1] != 0x01 {
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch reqHdr[3] {
	case 0x01:
		var ipb [4]byte
		if _, err := io.ReadFull(client, ipb[:]); err != nil {
			return
		}
		host = net.IP(ipb[:]).String()
	case 0x03:
		var ln [1]byte
		if _, err := io.ReadFull(client, ln[:]); err != nil {
			return
		}
		hb := make([]byte, ln[0])
		if _, err := io.ReadFull(client, hb); err != nil {
			return
		}
		host = string(hb)
	case 0x04:
		var ipb [16]byte
		if _, err := io.ReadFull(client, ipb[:]); err != nil {
			return
		}
		host = net.IP(ipb[:]).String()
	default:
		_, _ = client.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var pb [2]byte
	if _, err := io.ReadFull(client, pb[:]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(pb[:]))
	_ = client.SetDeadline(time.Time{})

	up, err := m.dialUpstreamSOCKS5(host, port)
	if err != nil {
		_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	_, _ = client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	spliceBidirectional(client, up)
}

func main() {
	httpListen := flag.String("http-listen", "127.0.0.1:9156", "HTTP CONNECT proxy listen address (empty to disable)")
	socksListen := flag.String("socks-listen", "127.0.0.1:9155", "SOCKS5 proxy listen address (empty to disable)")
	upstreamRaw := flag.String("upstream", "", "Comma-separated Tor SocksPort(s), e.g. gw:9141,gw:9142")
	mode := flag.String("mode", "per-conn", "Isolation mode: per-conn | pool | host")
	poolSize := flag.Uint64("pool-size", 16, "Circuit pool size when --mode pool")
	maxDials := flag.Int("max-concurrent-dials", 4, "Max simultaneous upstream SOCKS5 dials per Tor port")
	dialTimeout := flag.Float64("dial-timeout", 35.0, "Upstream SOCKS5 connect timeout (s)")
	flag.Parse()

	ups := parseUpstreams(*upstreamRaw)
	sems := make([]chan struct{}, len(ups))
	for i := range sems {
		sems[i] = make(chan struct{}, max(1, *maxDials))
	}
	cfg := &muxConfig{
		upstreams:   ups,
		dialSems:    sems,
		mode:        *mode,
		poolSize:    *poolSize,
		runID:       randomHex(5),
		dialTimeout: time.Duration(*dialTimeout * float64(time.Second)),
	}

	var wg sync.WaitGroup
	if *httpListen != "" {
		ln, err := net.Listen("tcp", *httpListen)
		if err != nil {
			log.Fatalf("HTTP listen %s: %v", *httpListen, err)
		}
		log.Printf("HTTP CONNECT proxy listening on %s -> upstreams=%v mode=%s gate=%d", *httpListen, ups, *mode, *maxDials)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go cfg.handleHTTPClient(c)
			}
		}()
	}
	if *socksListen != "" {
		ln, err := net.Listen("tcp", *socksListen)
		if err != nil {
			log.Fatalf("SOCKS5 listen %s: %v", *socksListen, err)
		}
		log.Printf("SOCKS5 proxy listening on %s -> upstreams=%v mode=%s gate=%d", *socksListen, ups, *mode, *maxDials)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go cfg.handleSOCKS5Client(c)
			}
		}()
	}
	wg.Wait()
}
