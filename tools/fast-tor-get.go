// High-throughput zero-RTT pipelined, adaptive-chunk, hedged multi-circuit HTTP/HTTPS
// downloader over Tor SOCKS5 (RFC 1929 user:pw stream isolation).
//
// Works against 100% unmodified stock Tor (including clean stock sys-whonix) with zero
// Tor code modifications, zero hop-count reduction, and zero extra Entry Guards:
//   - Per-proxy dial semaphore (--handshake-gate 4) prevents triggering upstream Tor's
//     O(N_exits * K_pending * N_circuits) CPU freeze (tpo/core/tor#40547).
//   - Adaptive chunk sizing (starts at --chunk-mb 2 to probe circuit speed, scales up to
//     --max-chunk-mb 8 on proven-fast circuits, shrinks back near tail) cuts inter-chunk
//     RTT stalls while keeping slow circuits cheap to evict.
//   - Optional HTTP/1.1 pipelining (--pipeline 2) sends the next Range GET before the
//     current chunk finishes so 3-hop/6-hop RTT gaps drop to 0 ms and Tor's Vegas cwnd
//     never drains between chunks (use --pipeline 1 for servers that disallow pipelining).
//   - Active slow-circuit eviction (--min-kibs / --evict-ratio) replaces slow relays with
//     fresh user:pw circuits so active slots converge to fast circuits.
//   - Speculative tail hedging (--hedge-tail) races idle fast circuits on remaining
//     in-flight chunks at the end of the transfer.
//   - Multi-proxy round-robin (--proxy gw:9141,gw:9142) and multi-URL striping (pass
//     multiple URLs for Onionbalance-style multi-backend .onion clusters).
//   - Strict HTTP 206 Content-Range validation, atomic temp-file publish, SHA-256 check.
//
// Build (zero external dependencies, Go 1.21+):
//   CGO_ENABLED=0 go build -o fast-tor-get tools/fast-tor-get.go
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var contentRangeRe = regexp.MustCompile(`^bytes\s+(\d+)-(\d+)/(\d+|\*)$`)
var errHedgeAborted = errors.New("span completed by another racer")

type permanentErr struct{ err error }

func (e permanentErr) Error() string { return e.err.Error() }
func (e permanentErr) Unwrap() error { return e.err }

type slowCircuitErr struct{ msg string }

func (e slowCircuitErr) Error() string { return e.msg }

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ", ") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

type targetSpec struct {
	rawURL  string
	scheme  string
	host    string
	port    int
	netloc  string
	path    string
	useTLS  bool
}

type span struct {
	id        int
	start     int64
	end       int64 // inclusive
	expected  int64
	startedAt time.Time
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func detectQubesGateway() string {
	out, err := exec.Command("qubesdb-read", "/qubes-gateway").Output()
	if err == nil {
		gw := strings.TrimSpace(string(out))
		if gw != "" {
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

func parseTarget(raw string) (targetSpec, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return targetSpec{}, fmt.Errorf("invalid URL: %s", raw)
	}
	useTLS := u.Scheme == "https"
	port := 80
	if useTLS {
		port = 443
	}
	if p := u.Port(); p != "" {
		port, err = strconv.Atoi(p)
		if err != nil || port <= 0 || port > 65535 {
			return targetSpec{}, fmt.Errorf("invalid port in URL: %s", raw)
		}
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	return targetSpec{
		rawURL: raw,
		scheme: u.Scheme,
		host:   u.Hostname(),
		port:   port,
		netloc: u.Host,
		path:   path,
		useTLS: useTLS,
	}, nil
}

func socks5Connect(ctx context.Context, proxyAddr string, t targetSpec, user, pass string, timeout time.Duration) (net.Conn, *bufio.Reader, error) {
	deadline := time.Now().Add(timeout)
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, nil, err
	}
	// Close the handshake socket immediately if transfer completes/cancels mid-SOCKS5!
	hsDone := make(chan struct{})
	defer close(hsDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-hsDone:
		}
	}()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = conn.SetDeadline(deadline)

	// Method negotiation: RFC 1929 username/password (0x02)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if resp[0] != 0x05 || resp[1] != 0x02 {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("SOCKS5 proxy rejected RFC1929 auth (%v)", resp)
	}

	// RFC 1929 subnegotiation
	authBuf := make([]byte, 0, 3+len(user)+len(pass))
	authBuf = append(authBuf, 0x01, byte(len(user)))
	authBuf = append(authBuf, user...)
	authBuf = append(authBuf, byte(len(pass)))
	authBuf = append(authBuf, pass...)
	if _, err := conn.Write(authBuf); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if resp[1] != 0x00 {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("SOCKS5 auth failed status=%d", resp[1])
	}

	// CONNECT request (IPv4 or remote hostname ATYP=0x03 for zero DNS leaks)
	var req []byte
	if ip := net.ParseIP(t.host).To4(); ip != nil {
		req = make([]byte, 10)
		req[0], req[1], req[2], req[3] = 0x05, 0x01, 0x00, 0x01
		copy(req[4:8], ip)
		binary.BigEndian.PutUint16(req[8:10], uint16(t.port))
	} else {
		hb := []byte(t.host)
		req = make([]byte, 4+1+len(hb)+2)
		req[0], req[1], req[2], req[3] = 0x05, 0x01, 0x00, 0x03
		req[4] = byte(len(hb))
		copy(req[5:5+len(hb)], hb)
		binary.BigEndian.PutUint16(req[5+len(hb):], uint16(t.port))
	}
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if hdr[1] != 0x00 {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("SOCKS5 CONNECT rep=%d", hdr[1])
	}
	switch hdr[3] {
	case 0x01:
		var skip [6]byte
		if _, err := io.ReadFull(conn, skip[:]); err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
	case 0x03:
		var ln [1]byte
		if _, err := io.ReadFull(conn, ln[:]); err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
		skip := make([]byte, int(ln[0])+2)
		if _, err := io.ReadFull(conn, skip); err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
	case 0x04:
		var skip [18]byte
		if _, err := io.ReadFull(conn, skip[:]); err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
	default:
		_ = conn.Close()
		return nil, nil, fmt.Errorf("unexpected SOCKS5 atyp=%d", hdr[3])
	}

	if t.useTLS {
		tc := tls.Client(conn, &tls.Config{ServerName: t.host, MinVersion: tls.VersionTLS12})
		if err := tc.Handshake(); err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
		conn = tc
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, bufio.NewReaderSize(conn, 256*1024), nil
}

func readHTTPHeaders(br *bufio.Reader, conn net.Conn, timeout time.Duration, checkAbort func() bool) (int, map[string]string, error) {
	deadline := time.Now().Add(timeout)
	readLine := func() (string, error) {
		for {
			if checkAbort != nil && checkAbort() {
				return "", errHedgeAborted
			}
			rem := time.Until(deadline)
			if rem <= 0 {
				return "", errors.New("HTTP header timeout")
			}
			step := min(rem, 1500*time.Millisecond)
			_ = conn.SetReadDeadline(time.Now().Add(step))
			line, err := br.ReadString('\n')
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return "", err
			}
			return line, nil
		}
	}
	statusLine, err := readLine()
	if err != nil {
		return 0, nil, err
	}
	parts := strings.Fields(statusLine)
	if len(parts) < 2 {
		return 0, nil, permanentErr{fmt.Errorf("malformed HTTP status line: %q", statusLine)}
	}
	code, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, nil, permanentErr{fmt.Errorf("malformed HTTP status code: %q", statusLine)}
	}
	hdrs := make(map[string]string, 16)
	totalHdr := len(statusLine)
	for {
		line, err := readLine()
		if err != nil {
			return 0, nil, err
		}
		totalHdr += len(line)
		if totalHdr > 65536 {
			return 0, nil, permanentErr{errors.New("HTTP headers exceeded 64 KiB")}
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			hdrs[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return code, hdrs, nil
}

func fetchSize(proxies []string, t targetSpec, extraHdrs string, maxRetries int, timeout time.Duration) (int64, error) {
	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		p := proxies[attempt%len(proxies)]
		conn, br, err := socks5Connect(context.Background(), p, t, fmt.Sprintf("head-%d-%s", attempt, randomHex(4)), randomHex(6), timeout)
		if err != nil {
			lastErr = err
			continue
		}
		req := fmt.Sprintf("HEAD %s HTTP/1.1\r\nHost: %s\r\n%sConnection: close\r\n\r\n", t.path, t.netloc, extraHdrs)
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		_, err = io.WriteString(conn, req)
		if err != nil {
			_ = conn.Close()
			lastErr = err
			continue
		}
		code, hdrs, err := readHTTPHeaders(br, conn, timeout, nil)
		_ = conn.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if code == 400 || code == 401 || code == 403 || code == 404 || code == 405 || code == 410 {
			return 0, permanentErr{fmt.Errorf("HEAD failed permanently with HTTP %d", code)}
		}
		if code != 200 {
			lastErr = fmt.Errorf("HEAD HTTP %d", code)
			continue
		}
		cl, ok := hdrs["content-length"]
		if !ok {
			lastErr = errors.New("HEAD response missing Content-Length")
			continue
		}
		sz, err := strconv.ParseInt(cl, 10, 64)
		if err != nil || sz < 0 {
			return 0, permanentErr{fmt.Errorf("invalid Content-Length %q", cl)}
		}
		return sz, nil
	}
	return 0, fmt.Errorf("HEAD failed after retries: %w", lastErr)
}

func pwriteAll(f *os.File, buf []byte, off int64) error {
	written := 0
	for written < len(buf) {
		n, err := f.WriteAt(buf[written:], off+int64(written))
		if err != nil {
			return err
		}
		written += n
	}
	return nil
}

// Dynamic work scheduler supporting adaptive chunk sizing (2..maxChunkMB MiB)
// and speculative tail hedging on remaining uncompleted spans.
type scheduler struct {
	mu           sync.Mutex
	totalSize    int64
	baseChunk    int64
	maxChunk     int64
	nextOff      int64
	nextID       int
	requeued     []span
	inFlight     map[int]span
	inFlightCnt  map[int]int
	doneSpans    map[int]bool
	attempts     map[int]int
	doneBytes    int64
	hedgeTail    bool
	maxRetries   int
	hedges       atomic.Int64
	retries      atomic.Int64
	evictions    atomic.Int64
	workerRates  map[int]map[int]float64 // pIdx -> wid -> KiB/s
	abort        atomic.Bool
	fatalErr     error
	totalWorkers int
	cancelAll    context.CancelFunc
}

func newScheduler(totalSize, baseChunk, maxChunk int64, hedgeTail bool, maxRetries, workers int, cancelAll context.CancelFunc) *scheduler {
	return &scheduler{
		totalSize:    totalSize,
		baseChunk:    baseChunk,
		maxChunk:     maxChunk,
		inFlight:     make(map[int]span),
		inFlightCnt:  make(map[int]int),
		doneSpans:    make(map[int]bool),
		attempts:     make(map[int]int),
		hedgeTail:    hedgeTail,
		maxRetries:   maxRetries,
		workerRates:  make(map[int]map[int]float64),
		totalWorkers: workers,
		cancelAll:    cancelAll,
	}
}

func (s *scheduler) isDone() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.doneBytes >= s.totalSize
}

func (s *scheduler) isSpanDone(id int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.doneSpans[id]
}

func (s *scheduler) setFatal(err error) {
	s.mu.Lock()
	if s.fatalErr == nil {
		s.fatalErr = err
	}
	s.mu.Unlock()
	s.abort.Store(true)
	if s.cancelAll != nil {
		s.cancelAll()
	}
}

func (s *scheduler) medianRateForProxy(pIdx int) (float64, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.workerRates[pIdx]
	if len(m) == 0 {
		return 0, 0
	}
	vals := make([]float64, 0, len(m))
	for _, v := range m {
		vals = append(vals, v)
	}
	sort.Float64s(vals)
	return vals[len(vals)/2], len(vals)
}

func (s *scheduler) setWorkerRate(pIdx, wid int, kibs float64) {
	s.mu.Lock()
	if kibs <= 0 {
		if m := s.workerRates[pIdx]; m != nil {
			delete(m, wid)
		}
	} else {
		if s.workerRates[pIdx] == nil {
			s.workerRates[pIdx] = make(map[int]float64)
		}
		s.workerRates[pIdx][wid] = kibs
	}
	s.mu.Unlock()
}

// pick returns next span for wid (sizing larger for proven-fast circuits while shrinking near tail).
func (s *scheduler) pick(wid int, provenFast bool, allowHedge bool) (span, bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.abort.Load() || s.doneBytes >= s.totalSize {
		return span{}, false, false
	}
	if len(s.requeued) > 0 {
		sp := s.requeued[0]
		s.requeued = s.requeued[1:]
		s.inFlight[sp.id] = sp
		s.inFlightCnt[sp.id]++
		return sp, false, true
	}
	if s.nextOff < s.totalSize {
		rem := s.totalSize - s.nextOff
		sz := s.baseChunk
		if provenFast && s.maxChunk > s.baseChunk {
			// Keep enough smaller chunks near the tail for tight work-stealing & hedging
			tailReserve := int64(s.totalWorkers) * s.baseChunk * 2
			if rem > tailReserve {
				sz = s.maxChunk
			} else if rem > int64(s.totalWorkers)*s.baseChunk {
				sz = min(s.maxChunk, s.baseChunk*2)
			}
		}
		if sz > rem {
			sz = rem
		}
		id := s.nextID
		s.nextID++
		sp := span{id: id, start: s.nextOff, end: s.nextOff + sz - 1, expected: sz, startedAt: time.Now()}
		s.nextOff += sz
		s.inFlight[id] = sp
		s.inFlightCnt[id] = 1
		return sp, false, true
	}
	if s.hedgeTail && allowHedge {
		// Allow up to 4 warm fast racers per tail span; prefer fewest racers then oldest span.
		bestID := -1
		bestCnt := 999
		var bestAge time.Time
		for id, cnt := range s.inFlightCnt {
			if !s.doneSpans[id] && cnt < 4 {
				age := s.inFlight[id].startedAt
				if cnt < bestCnt || (cnt == bestCnt && (bestID < 0 || age.Before(bestAge))) {
					bestCnt = cnt
					bestAge = age
					bestID = id
				}
			}
		}
		if bestID >= 0 {
			sp := s.inFlight[bestID]
			s.inFlightCnt[bestID]++
			s.hedges.Add(1)
			return sp, true, true
		}
	}
	return span{}, false, false
}

func (s *scheduler) finish(sp span, committed bool, isHedge bool, failedErr error) {
	s.mu.Lock()
	justCompleted := false
	if committed && !s.doneSpans[sp.id] {
		s.doneSpans[sp.id] = true
		s.doneBytes += sp.expected
		if s.doneBytes >= s.totalSize {
			justCompleted = true
		}
	}
	cnt := s.inFlightCnt[sp.id] - 1
	if cnt <= 0 {
		delete(s.inFlightCnt, sp.id)
		delete(s.inFlight, sp.id)
	} else {
		s.inFlightCnt[sp.id] = cnt
	}
	if !committed && !s.doneSpans[sp.id] {
		if failedErr != nil && !isHedge {
			s.attempts[sp.id]++
			if s.attempts[sp.id] > s.maxRetries {
				if s.fatalErr == nil {
					s.fatalErr = fmt.Errorf("span %d (%d-%d) failed after %d attempts: %w",
						sp.id, sp.start, sp.end, s.attempts[sp.id], failedErr)
				}
				s.abort.Store(true)
				s.mu.Unlock()
				if s.cancelAll != nil {
					s.cancelAll()
				}
				return
			}
		}
		if cnt <= 0 && !s.abort.Load() {
			// Put at front so fast circuits pick it up immediately
			sp.startedAt = time.Now()
			s.requeued = append([]span{sp}, s.requeued...)
		}
	}
	s.mu.Unlock()
	if justCompleted && s.cancelAll != nil {
		s.cancelAll()
	}
}

func main() {
	var (
		output         string
		workers        int
		chunkMB        int
		maxChunkMB     int
		pipelineDepth  int
		proxyRaw       string
		headers        stringList
		knownSize      int64
		expectedSHA    string
		maxRetries     int
		handshakeGate  int
		minKiBs        float64
		evictRatio     float64
		evictGrace     float64
		maxEvictions   int
		hedgeTail      bool
		connectTimeout float64
		chunkTimeout   float64
		stallTimeout   float64
	)

	flag.StringVar(&output, "o", "", "Output file path (required)")
	flag.IntVar(&workers, "w", 24, "Concurrent Tor circuits")
	flag.IntVar(&chunkMB, "chunk-mb", 2, "Initial/tail chunk size in MiB")
	flag.IntVar(&maxChunkMB, "max-chunk-mb", 4, "Adaptive max chunk size in MiB for proven-fast circuits")
	flag.IntVar(&pipelineDepth, "pipeline", 2, "HTTP/1.1 pipeline depth per warm circuit (1 disables pipelining)")
	flag.StringVar(&proxyRaw, "proxy", "", "Comma-separated Tor SocksPort(s), e.g. gw:9141,gw:9142")
	flag.Var(&headers, "header", "Extra HTTP header (repeatable)")
	flag.Int64Var(&knownSize, "size", 0, "Skip HEAD if total size in bytes is known")
	flag.StringVar(&expectedSHA, "expected-sha256", "", "Verify final file SHA-256 before atomic publish")
	flag.IntVar(&maxRetries, "max-retries", 6, "Max retries per span on transient errors")
	flag.IntVar(&handshakeGate, "handshake-gate", 4, "Max simultaneous SOCKS5 dials per proxy port")
	flag.Float64Var(&minKiBs, "min-kibs", 200.0, "Evict circuits slower than this KiB/s after grace")
	flag.Float64Var(&evictRatio, "evict-ratio", 0.25, "Evict circuits slower than this fraction of peer median")
	flag.Float64Var(&evictGrace, "evict-grace", 3.0, "Seconds before slow-circuit eviction triggers")
	flag.IntVar(&maxEvictions, "max-evictions", 120, "Upper bound on slow-circuit evictions (good Tor citizenship)")
	flag.BoolVar(&hedgeTail, "hedge-tail", true, "Speculatively race remaining tail chunks on idle fast circuits")
	flag.Float64Var(&connectTimeout, "connect-timeout", 25.0, "SOCKS5 connect timeout (s)")
	flag.Float64Var(&chunkTimeout, "chunk-timeout", 45.0, "Per-chunk deadline (s)")
	flag.Float64Var(&stallTimeout, "stall-timeout", 12.0, "Per-read stall timeout (s)")
	flag.Parse()

	rawURLs := flag.Args()
	if output == "" || len(rawURLs) == 0 {
		fmt.Fprintf(os.Stderr, "Usage: %s -o FILE [flags] URL [URL...]\n", os.Args[0])
		os.Exit(2)
	}
	if workers < 1 || chunkMB < 1 || pipelineDepth < 1 {
		fmt.Fprintf(os.Stderr, "ERROR: workers, chunk-mb, and pipeline must be >= 1\n")
		os.Exit(2)
	}
	if maxChunkMB < chunkMB {
		maxChunkMB = chunkMB
	}

	var targets []targetSpec
	for _, u := range rawURLs {
		ts, err := parseTarget(u)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
			os.Exit(2)
		}
		targets = append(targets, ts)
	}

	proxies := parseProxies(proxyRaw)
	dialSems := make([]chan struct{}, len(proxies))
	for i := range dialSems {
		dialSems[i] = make(chan struct{}, max(1, handshakeGate))
	}

	var extraHdrBuilder strings.Builder
	for _, h := range headers {
		extraHdrBuilder.WriteString(h)
		extraHdrBuilder.WriteString("\r\n")
	}
	extraHdrs := extraHdrBuilder.String()

	tStart := time.Now()
	totalSize := knownSize
	if totalSize <= 0 {
		sz, err := fetchSize(proxies, targets[0], extraHdrs, maxRetries, time.Duration(connectTimeout*float64(time.Second)))
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
			os.Exit(1)
		}
		totalSize = sz
	}

	sinkMode := (output == "/dev/null")
	tmpOut := fmt.Sprintf("%s.part.%d", output, os.Getpid())
	var f *os.File
	if !sinkMode {
		var err error
		f, err = os.OpenFile(tmpOut, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o644)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: open %s: %v\n", tmpOut, err)
			os.Exit(1)
		}
		if err := f.Truncate(totalSize); err != nil {
			_ = f.Close()
			_ = os.Remove(tmpOut)
			fmt.Fprintf(os.Stderr, "ERROR: truncate: %v\n", err)
			os.Exit(1)
		}
	}

	baseChunk := int64(chunkMB) * 1024 * 1024
	maxChunk := int64(maxChunkMB) * 1024 * 1024
	runCtx, cancelAll := context.WithCancel(context.Background())
	defer cancelAll()
	sched := newScheduler(totalSize, baseChunk, maxChunk, hedgeTail, maxRetries, workers, cancelAll)
	runID := randomHex(5)

	var firstByteAt atomic.Int64 // unix nanos of first payload byte
	var totalBytesWire atomic.Int64

	// Sample 1-second sustained rate history for peak & median telemetry
	var peak1sMbps atomic.Uint64
	var samplesMu sync.Mutex
	var samplesMbps []float64
	stopMon := make(chan struct{})
	go func() {
		tk := time.NewTicker(1 * time.Second)
		defer tk.Stop()
		var prev int64
		for {
			select {
			case <-stopMon:
				return
			case <-tk.C:
				cur := totalBytesWire.Load()
				delta := cur - prev
				prev = cur
				rateMbps := float64(delta) * 8.0 / 1e6
				if delta > 0 {
					samplesMu.Lock()
					samplesMbps = append(samplesMbps, rateMbps)
					samplesMu.Unlock()
				}
				mbps := uint64(rateMbps * 100.0)
				for {
					old := peak1sMbps.Load()
					if mbps <= old || peak1sMbps.CompareAndSwap(old, mbps) {
						break
					}
				}
			}
		}
	}()

	connDur := time.Duration(connectTimeout * float64(time.Second))
	chunkDur := time.Duration(chunkTimeout * float64(time.Second))
	stallDur := time.Duration(stallTimeout * float64(time.Second))

	var wg sync.WaitGroup
	nWorkers := workers
	maxSpans := int((totalSize + baseChunk - 1) / baseChunk)
	if nWorkers > maxSpans && maxSpans > 0 {
		nWorkers = maxSpans
	}

	for wid := 0; wid < nWorkers; wid++ {
		wg.Add(1)
		go func(wid int) {
			defer wg.Done()
			pIdx := wid % len(proxies)
			tIdx := wid % len(targets)
			pAddr := proxies[pIdx]
			tSpec := targets[tIdx]

			var conn net.Conn
			var br *bufio.Reader
			gen := 0
			provenFast := false

			type queuedReq struct {
				sp      span
				isHedge bool
			}
			var q []queuedReq

			closeConn := func(releaseQueue bool, errForQueue error) {
				if conn != nil {
					_ = conn.Close()
					conn = nil
					br = nil
				}
				provenFast = false
				if releaseQueue {
					for _, qr := range q {
						sched.finish(qr.sp, false, qr.isHedge, errForQueue)
					}
					q = q[:0]
				}
			}
			defer closeConn(true, nil)

			sendRangeReq := func(sp span) error {
				req := fmt.Sprintf(
					"GET %s HTTP/1.1\r\nHost: %s\r\nRange: bytes=%d-%d\r\n%sConnection: keep-alive\r\n\r\n",
					tSpec.path, tSpec.netloc, sp.start, sp.end, extraHdrs,
				)
				_ = conn.SetWriteDeadline(time.Now().Add(stallDur))
				_, err := io.WriteString(conn, req)
				return err
			}

			for !sched.abort.Load() && !sched.isDone() {
				// Establish circuit if needed (never dial cold circuits solely to hedge tail spans!)
				if conn == nil {
					sp, isHedge, ok := sched.pick(wid, false, false)
					if !ok {
						// No unstarted spans left; let already-warm fast circuits finish & hedge the tail.
						if sched.isDone() {
							break
						}
						time.Sleep(50 * time.Millisecond)
						continue
					}
					if sched.isSpanDone(sp.id) {
						sched.finish(sp, false, isHedge, nil)
						continue
					}

					user := fmt.Sprintf("w%d-g%d-%s", wid, gen, runID)
					pass := fmt.Sprintf("%s-%d-%d", runID, wid, gen)
					select {
					case <-runCtx.Done():
						sched.finish(sp, false, isHedge, nil)
						return
					case dialSems[pIdx] <- struct{}{}:
					}
					if runCtx.Err() != nil || sched.abort.Load() || sched.isSpanDone(sp.id) {
						<-dialSems[pIdx]
						sched.finish(sp, false, isHedge, nil)
						if runCtx.Err() != nil {
							return
						}
						continue
					}
					c, r, err := socks5Connect(runCtx, pAddr, tSpec, user, pass, connDur)
					<-dialSems[pIdx]
					if err != nil {
						if runCtx.Err() != nil {
							sched.finish(sp, false, isHedge, nil)
							return
						}
						gen++
						sched.retries.Add(1)
						sched.setWorkerRate(pIdx, wid, 0)
						sched.finish(sp, false, isHedge, err)
						continue
					}
					// Also close active socket instantly if runCtx finishes while reading!
					go func(cc net.Conn) {
						<-runCtx.Done()
						_ = cc.Close()
					}(c)
					conn, br = c, r
					if err := sendRangeReq(sp); err != nil {
						gen++
						sched.retries.Add(1)
						closeConn(false, nil)
						sched.finish(sp, false, isHedge, err)
						continue
					}
					q = append(q, queuedReq{sp: sp, isHedge: isHedge})
				}

				// Refill HTTP/1.1 pipeline on warm circuits (never pipeline hedged chunks)
				targetDepth := 1
				if provenFast && pipelineDepth > 1 {
					targetDepth = pipelineDepth
				}
				for len(q) < targetDepth && !sched.abort.Load() && !sched.isDone() {
					sp, _, ok := sched.pick(wid, provenFast, false)
					if !ok {
						break
					}
					if err := sendRangeReq(sp); err != nil {
						sched.finish(sp, false, false, err)
						closeConn(true, err)
						gen++
						sched.retries.Add(1)
						break
					}
					q = append(q, queuedReq{sp: sp, isHedge: false})
				}

				if len(q) == 0 {
					// Warm connection idle — pick next chunk (warm circuits may hedge tail spans!)
					sp, isHedge, ok := sched.pick(wid, provenFast, true)
					if !ok {
						time.Sleep(30 * time.Millisecond)
						continue
					}
					if err := sendRangeReq(sp); err != nil {
						sched.finish(sp, false, isHedge, err)
						closeConn(true, err)
						gen++
						sched.retries.Add(1)
						continue
					}
					q = append(q, queuedReq{sp: sp, isHedge: isHedge})
				}

				// Read response for head of pipeline
				cur := q[0]
				q = q[1:]
				sp := cur.sp
				cStart := time.Now()

				code, hdrs, err := readHTTPHeaders(br, conn, stallDur, func() bool { return sched.isSpanDone(sp.id) })
				if err != nil {
					if errors.Is(err, errHedgeAborted) {
						sched.finish(sp, false, cur.isHedge, nil)
						closeConn(true, nil)
						continue
					}
					var pe permanentErr
					if errors.As(err, &pe) {
						sched.finish(sp, false, cur.isHedge, nil)
						closeConn(true, nil)
						sched.setFatal(pe)
						return
					}
					sched.finish(sp, false, cur.isHedge, err)
					closeConn(true, nil)
					gen++
					sched.retries.Add(1)
					sched.setWorkerRate(pIdx, wid, 0)
					continue
				}

				if code == 400 || code == 401 || code == 403 || code == 404 || code == 405 || code == 410 || code == 416 {
					sched.finish(sp, false, cur.isHedge, nil)
					closeConn(true, nil)
					sched.setFatal(permanentErr{fmt.Errorf("HTTP %d on span %d (%d-%d)", code, sp.id, sp.start, sp.end)})
					return
				}
				if strings.Contains(strings.ToLower(hdrs["transfer-encoding"]), "chunked") {
					sched.finish(sp, false, cur.isHedge, nil)
					closeConn(true, nil)
					sched.setFatal(permanentErr{errors.New("chunked Transfer-Encoding unsupported for range bodies")})
					return
				}
				if code == 206 {
					m := contentRangeRe.FindStringSubmatch(hdrs["content-range"])
					if len(m) != 4 {
						sched.finish(sp, false, cur.isHedge, nil)
						closeConn(true, nil)
						sched.setFatal(permanentErr{fmt.Errorf("invalid Content-Range %q", hdrs["content-range"])})
						return
					}
					rs, _ := strconv.ParseInt(m[1], 10, 64)
					re, _ := strconv.ParseInt(m[2], 10, 64)
					if rs != sp.start || re != sp.end {
						sched.finish(sp, false, cur.isHedge, nil)
						closeConn(true, nil)
						sched.setFatal(permanentErr{fmt.Errorf("Content-Range mismatch %d-%d != %d-%d", rs, re, sp.start, sp.end)})
						return
					}
					if m[3] != "*" {
						rt, _ := strconv.ParseInt(m[3], 10, 64)
						if rt != totalSize {
							sched.finish(sp, false, cur.isHedge, nil)
							closeConn(true, nil)
							sched.setFatal(permanentErr{fmt.Errorf("Content-Range total %d != %d", rt, totalSize)})
							return
						}
					}
				} else if code == 200 && sp.start == 0 && sp.end == totalSize-1 {
					// ok for single-chunk whole file
				} else {
					err := fmt.Errorf("unexpected HTTP %d", code)
					sched.finish(sp, false, cur.isHedge, err)
					closeConn(true, nil)
					gen++
					sched.retries.Add(1)
					continue
				}

				if clStr, ok := hdrs["content-length"]; ok {
					cl, _ := strconv.ParseInt(clStr, 10, 64)
					if cl != sp.expected {
						sched.finish(sp, false, cur.isHedge, nil)
						closeConn(true, nil)
						sched.setFatal(permanentErr{fmt.Errorf("Content-Length %d != expected %d", cl, sp.expected)})
						return
					}
				}

				// Stream body directly into preallocated buffer with slow-circuit monitoring
				buf := make([]byte, sp.expected)
				got := int64(0)
				bStart := time.Now()
				winStart := bStart
				winBytes := int64(0)
				var bodyErr error
				abortedHedge := false

				// Pipeline refill while reading this chunk so next GET is already on wire!
				if provenFast && pipelineDepth > 1 && len(q) < pipelineDepth-1 && strings.ToLower(hdrs["connection"]) != "close" {
					if nextSp, _, ok := sched.pick(wid, true, false); ok {
						if err := sendRangeReq(nextSp); err == nil {
							q = append(q, queuedReq{sp: nextSp, isHedge: false})
						} else {
							sched.finish(nextSp, false, false, err)
						}
					}
				}

				for got < sp.expected {
					if sched.isSpanDone(sp.id) {
						abortedHedge = true
						break
					}
					now := time.Now()
					el := now.Sub(bStart).Seconds()
					winEl := now.Sub(winStart).Seconds()
					if (el >= evictGrace || winEl >= 2.0) && got < sp.expected && int(sched.evictions.Load()) < maxEvictions {
						floor := minKiBs
						if med, cnt := sched.medianRateForProxy(pIdx); cnt >= 4 {
							if med*evictRatio > floor {
								floor = med * evictRatio
							}
						}
						if el >= evictGrace {
							curKiBs := (float64(got) / 1024.0) / el
							if curKiBs < floor {
								bodyErr = slowCircuitErr{fmt.Sprintf("slow %.0f < %.0f KiB/s", curKiBs, floor)}
								break
							}
						}
						if winEl >= 2.0 {
							winKiBs := (float64(winBytes) / 1024.0) / winEl
							if winKiBs < floor {
								bodyErr = slowCircuitErr{fmt.Sprintf("stalled window %.0f < %.0f KiB/s", winKiBs, floor)}
								break
							}
							winStart = now
							winBytes = 0
						}
					}
					remDead := chunkDur - time.Since(cStart)
					if remDead <= 0 {
						bodyErr = errors.New("chunk deadline exceeded")
						break
					}
					rd := min(stallDur, 2*time.Second)
					if remDead < rd {
						rd = remDead
					}
					_ = conn.SetReadDeadline(time.Now().Add(rd))
					want := min(int64(256*1024), sp.expected-got)
					n, rerr := br.Read(buf[got : got+want])
					if n > 0 {
						if firstByteAt.Load() == 0 {
							firstByteAt.CompareAndSwap(0, time.Now().UnixNano())
						}
						got += int64(n)
						winBytes += int64(n)
						totalBytesWire.Add(int64(n))
					}
					if rerr != nil {
						if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
							// Timeout tick lets us re-check doneSpans & 2s window rate even on zero bytes!
							if time.Since(bStart) < chunkDur && time.Since(winStart) < stallDur {
								continue
							}
						}
						if got < sp.expected {
							bodyErr = rerr
						}
						break
					}
				}

				if abortedHedge {
					sched.finish(sp, false, cur.isHedge, nil)
					closeConn(true, nil)
					continue
				}
				if bodyErr != nil {
					var se slowCircuitErr
					if errors.As(bodyErr, &se) {
						sched.evictions.Add(1)
						sched.finish(sp, false, cur.isHedge, nil)
					} else {
						sched.retries.Add(1)
						sched.finish(sp, false, cur.isHedge, bodyErr)
					}
					closeConn(true, nil)
					gen++
					sched.setWorkerRate(pIdx, wid, 0)
					continue
				}

				// Commit full verified chunk via pwrite (or discard cleanly in /dev/null benchmark mode)
				if !sched.isSpanDone(sp.id) {
					if !sinkMode {
						if err := pwriteAll(f, buf, sp.start); err != nil {
							sched.finish(sp, false, cur.isHedge, nil)
							closeConn(true, nil)
							sched.setFatal(permanentErr{fmt.Errorf("local pwrite: %w", err)})
							return
						}
					}
					sched.finish(sp, true, cur.isHedge, nil)
				} else {
					sched.finish(sp, false, cur.isHedge, nil)
				}

				dt := max(0.01, time.Since(bStart).Seconds())
				rateKiBs := (float64(sp.expected) / 1024.0) / dt
				sched.setWorkerRate(pIdx, wid, rateKiBs)
				if rateKiBs >= max(minKiBs*2.0, 500.0) {
					provenFast = true
				}

				if strings.ToLower(hdrs["connection"]) == "close" {
					closeConn(true, nil)
				}
			}
		}(wid)
	}

	wg.Wait()
	close(stopMon)

	if sched.fatalErr != nil {
		if !sinkMode {
			_ = f.Close()
			_ = os.Remove(tmpOut)
		}
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", sched.fatalErr)
		os.Exit(1)
	}
	if !sched.isDone() {
		if !sinkMode {
			_ = f.Close()
			_ = os.Remove(tmpOut)
		}
		fmt.Fprintf(os.Stderr, "ERROR: incomplete transfer\n")
		os.Exit(1)
	}

	tXferDone := time.Now()
	wall := tXferDone.Sub(tStart).Seconds()
	steadyWall := wall
	if fb := firstByteAt.Load(); fb > 0 {
		steadyWall = tXferDone.Sub(time.Unix(0, fb)).Seconds()
		if steadyWall < 0.01 {
			steadyWall = wall
		}
	}

	shaHex := "sink-verified-ranges"
	if !sinkMode {
		if err := f.Sync(); err != nil {
			_ = f.Close()
			_ = os.Remove(tmpOut)
			fmt.Fprintf(os.Stderr, "ERROR: fsync: %v\n", err)
			os.Exit(1)
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			_ = f.Close()
			_ = os.Remove(tmpOut)
			fmt.Fprintf(os.Stderr, "ERROR: seek: %v\n", err)
			os.Exit(1)
		}
		h := sha256.New()
		if _, err := io.CopyBuffer(h, f, make([]byte, 1024*1024)); err != nil {
			_ = f.Close()
			_ = os.Remove(tmpOut)
			fmt.Fprintf(os.Stderr, "ERROR: sha256 read: %v\n", err)
			os.Exit(1)
		}
		_ = f.Close()
		shaHex = hex.EncodeToString(h.Sum(nil))
		if expectedSHA != "" && !strings.EqualFold(shaHex, expectedSHA) {
			_ = os.Remove(tmpOut)
			fmt.Fprintf(os.Stderr, "ERROR: sha256 mismatch got=%s want=%s\n", shaHex, expectedSHA)
			os.Exit(1)
		}
		if err := os.Rename(tmpOut, output); err != nil {
			_ = os.Remove(tmpOut)
			fmt.Fprintf(os.Stderr, "ERROR: rename: %v\n", err)
			os.Exit(1)
		}
	}

	samplesMu.Lock()
	sCopy := append([]float64(nil), samplesMbps...)
	samplesMu.Unlock()
	p50 := 0.0
	if len(sCopy) > 0 {
		sort.Float64s(sCopy)
		p50 = sCopy[len(sCopy)/2]
	}

	e2eMiBs := float64(totalSize) / (wall * 1024 * 1024)
	e2eMbps := float64(totalSize) * 8.0 / (wall * 1e6)
	stMbps := float64(totalSize) * 8.0 / (steadyWall * 1e6)
	p1s := float64(peak1sMbps.Load()) / 100.0
	fmt.Printf(
		"FAST_TOR_OK bytes=%d workers=%d wall=%.2fs e2e=%.2fMiB/s (%.2fMbps) steady=%.2fMbps p50_1s=%.2fMbps peak1s=%.2fMbps retries=%d evictions=%d hedges=%d sha256=%s\n",
		totalSize, nWorkers, wall, e2eMiBs, e2eMbps, stMbps, p50, p1s,
		sched.retries.Load(), sched.evictions.Load(), sched.hedges.Load(), shaHex,
	)
}
