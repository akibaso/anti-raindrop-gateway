package shaper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	defaultUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	maxHdrLen = 64 * 1024
)

var (
	listenAddr     = flag.String("listen", "127.0.0.1:1082", "SOCKS5 listen address")
	tproxyAddr     = flag.String("tproxy", "0.0.0.0:1083", "Direct TCP TPROXY listen address (IP_TRANSPARENT)")
	quicRejectAddr = flag.String("quic-reject", "0.0.0.0:1084", "UDP TPROXY QUIC Version-Negotiation fast-reject listen address")
	cakeIf         = flag.String("cake-if", "eth0", "WAN interface for half-duplex/burst-aware adaptive CAKE upload shaping")
	statsAddr      = flag.String("stats", "127.0.0.1:9092", "HTTP JSON stats listen address")
	outMark        = flag.Int("mark", 7896, "SO_MARK on outbound WAN sockets (0x1ed8 -> main table)")
	targetUA       = flag.String("ua", defaultUA, "Unified User-Agent for HTTP traffic")
	sliceDelay     = flag.Duration("slice-delay", 150*time.Microsecond, "Inter-segment flush delay for first-flight micro-slicing")
)

type Metrics struct {
	ActiveConns            atomic.Int64
	TotalConns             atomic.Int64
	HTTPConns              atomic.Int64
	HTTPRequestsRewrote    atomic.Int64
	HeadersStripped        atomic.Int64
	PrivateIPSanitized     atomic.Int64
	WeChatPreservedSlice   atomic.Int64
	TencentUploadPreserved atomic.Int64
	TLSFragmented          atomic.Int64
	BinaryMicroSliced      atomic.Int64
	DPIInjectBlocked       atomic.Int64
	BlockedBogusDest       atomic.Int64
	QUICPacketsIntercepted atomic.Int64
	QUICVNRepliesSent      atomic.Int64
	DeadWANEndpointsCached atomic.Int64
	FirstFlightRescued     atomic.Int64
	BulkFlowsDemoted       atomic.Int64 // Configured background-client non-web flows marked CS1 Bulk
	CakeCurrentMbit        atomic.Int64
	CakeAdjustments        atomic.Int64
	RaceFallback           atomic.Int64 // 竞速闸（raceSem）满，退回单发 dialOnce 的次数
	RaceHedgedSent         atomic.Int64 // 交互道首包未在 220/500ms 内返回、实际触发补发竞速 SYN 的次数
	RaceHedgedWon          atomic.Int64 // 交互道由 +220/+500ms 竞速 SYN 抢先建链成功（挽救首包丢包）的次数
	FgTokenWaits           atomic.Int64 // 交互道突发超过 24 路进入 15ms 平滑排队的次数
	FgTokenWaitMsMax       atomic.Int64
	BgTokenWaits           atomic.Int64 // Background client SYN token-bucket wait count
	BgTokenTimeouts        atomic.Int64 // Background client SYN token-bucket maxWait timeout count
	BgTokenWaitMsTotal     atomic.Int64
	BgTokenWaitMsMax       atomic.Int64
	BytesUp                atomic.Uint64
	BytesDown              atomic.Uint64
	StartedAt              time.Time
}

type ConnTrace struct {
	Time        string `json:"time"`
	Client      string `json:"client"`
	Target      string `json:"target"`
	Proto       string `json:"proto"`
	Info        string `json:"info,omitempty"`
	DialMs      int64  `json:"dial_ms"`
	FirstReqMs  int64  `json:"first_req_ms"`
	FirstRespMs int64  `json:"first_resp_ms"`
	TotalMs     int64  `json:"total_ms"`
	UpBytes     int64  `json:"up_bytes"`
	DownBytes   int64  `json:"down_bytes"`
	Err         string `json:"err,omitempty"`
}

type DiagRing struct {
	mu      sync.Mutex
	recent  []ConnTrace
	slow    []ConnTrace
	uploads []ConnTrace
}

var diagRing = &DiagRing{}

func (d *DiagRing) Record(tr ConnTrace) {
	// Keep recent interactive traces bounded so diagnostics stay focused on active flows.
	skipNoise := false
	d.mu.Lock()
	defer d.mu.Unlock()
	if !skipNoise {
		d.recent = append(d.recent, tr)
		if len(d.recent) > 120 {
			d.recent = d.recent[len(d.recent)-120:]
		}
	}
	if !skipNoise && (tr.DialMs >= 100 || tr.Err != "") {
		d.slow = append(d.slow, tr)
		if len(d.slow) > 80 {
			d.slow = d.slow[len(d.slow)-80:]
		}
	}
	if !skipNoise && tr.UpBytes >= 8000 {
		d.uploads = append(d.uploads, tr)
		if len(d.uploads) > 80 {
			d.uploads = d.uploads[len(d.uploads)-80:]
		}
	}
}

var metrics = &Metrics{StartedAt: time.Now()}

// Headers that either expose proxy usage or leak multi-OS/mobile device fingerprints
// (e.g. Chromium Client Hints conflicting with unified User-Agent).
var stripHeaders = map[string]struct{}{
	"via":                         {},
	"x-forwarded-for":             {},
	"x-real-ip":                   {},
	"forwarded":                   {},
	"proxy-connection":            {},
	"x-client-ip":                 {},
	"true-client-ip":              {},
	"cf-connecting-ip":            {},
	"http_x_forwarded_for":        {},
	"sec-ch-ua":                   {},
	"sec-ch-ua-mobile":            {},
	"sec-ch-ua-platform":          {},
	"sec-ch-ua-platform-version":  {},
	"sec-ch-ua-model":             {},
	"sec-ch-ua-arch":              {},
	"sec-ch-ua-bitness":           {},
	"sec-ch-ua-full-version":      {},
	"sec-ch-ua-full-version-list": {},
	"sec-ch-ua-wow64":             {},
	"sec-ch-ua-form-factors":      {},
	"device-memory":               {},
	"x-requested-with":            {},
	"x-ucbrowser-ua":              {},
	"x-operamini-phone-ua":        {},
	"x-wap-profile":               {},
}

var bogusNets []*net.IPNet
var lanNets []*net.IPNet
var backgroundClientNets []*net.IPNet
var campusAllowedPrivatePorts = map[int]bool{
	21: true, 22: true, 80: true, 111: true, 135: true, 139: true,
	443: true, 445: true, 1433: true, 2049: true, 2179: true, 2222: true,
	3000: true, 3260: true, 3306: true, 3389: true, 5000: true, 5173: true,
	5432: true, 5900: true, 5985: true, 5986: true, 6006: true, 6379: true,
	7860: true, 8000: true, 8080: true, 8443: true, 8501: true, 8888: true,
	9000: true, 9090: true, 11434: true, 27017: true,
}

func isP2PProbePort(port int) bool {
	return port == 137 || port == 138 ||
		(port >= 11010 && port <= 11012) ||
		(port >= 60100 && port <= 60119)
}

func initBogusNets() {
	// Always block loopback, link-local, RFC 6598 CGNAT, IETF protocol/benchmark/doc ranges, multicast/reserved.
	bogusNets = nil
	cidrs := []string{
		"0.0.0.0/8",
		"127.0.0.0/8",
		"100.64.0.0/10",
		"169.254.0.0/16",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"224.0.0.0/4",
		"240.0.0.0/4",
	}
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err == nil {
			bogusNets = append(bogusNets, n)
		}
	}
	lanNets = parseCIDRs(getenvList("LAN4_CIDR", "192.168.100.0/24"))
	backgroundClientNets = parseCIDRs(getenvList("BACKGROUND_CLIENT_CIDRS", ""))
}

func getenvList(key, fallback string) []string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		v = fallback
	}
	if v == "" {
		return nil
	}
	return strings.Split(v, ",")
}

func parseCIDRs(values []string) []*net.IPNet {
	var out []*net.IPNet
	for _, value := range values {
		if _, network, err := net.ParseCIDR(strings.TrimSpace(value)); err == nil {
			out = append(out, network)
		}
	}
	return out
}

func isRFC1918(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	return ip4[0] == 10 ||
		(ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31) ||
		(ip4[0] == 192 && ip4[1] == 168)
}

func isLANSubnet(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	for _, network := range lanNets {
		if network.Contains(ip4) {
			return true
		}
	}
	return false
}

func shouldBlockDest(ip net.IP, port int) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return true // IPv6 disabled on campus WAN
	}
	for _, n := range bogusNets {
		if n.Contains(ip4) {
			return true
		}
	}
	if isLANSubnet(ip4) {
		return true
	}
	// Block P2P private-IP hole-punching probes to RFC1918 while permitting
	// campus intranet web/DNS/SSH service ports on RFC1918 subnets outside LAN.
	if isRFC1918(ip4) {
		if isP2PProbePort(port) {
			return true
		}
		if !campusAllowedPrivatePorts[port] {
			return true
		}
	}
	return false
}

// Per-role connection pacing:
//   - Interactive media uploads (including WeChat/QQ Highway dynamic *3861 high ports) use the foreground race lane.
//   - Optional bulk/background client CIDRs configured via BACKGROUND_CLIENT_CIDRS use an isolated background token bucket.
const (
	linuxTCPSynCnt       = 7   // Linux IPPROTO_TCP TCP_SYNCNT
	linuxTCPUserTimeout  = 18  // Linux IPPROTO_TCP TCP_USER_TIMEOUT (ms)
	linuxIPOrigDstAddr   = 20  // Linux SOL_IP IP_ORIGDSTADDR / IP_RECVORIGDSTADDR
	linuxSOReusePort     = 15  // Linux SOL_SOCKET SO_REUSEPORT (amd64)
	tcpInfoBytesAckedOff = 120 // Verified offset of tcpi_bytes_acked in Linux struct tcp_info

	tosBulkCS1 = 0x20 // CAKE diffserv3 Bulk tin for configured background flows
)

var (
	bgWebPorts = map[int]bool{
		53: true, 80: true, 443: true, 853: true, 8000: true, 8080: true, 8443: true,
	}
	fgTokens    = make(chan struct{}, 64)
	fgTokenOnce sync.Once
	bgSynTokens = make(chan struct{}, 8)
	bgTokenOne  sync.Once
	raceSem     = make(chan struct{}, 64)

	dstBurstMu  sync.Mutex
	dstBurstMap = make(map[[4]byte]*dstBurstEntry)
)

type dstBurstEntry struct {
	winStart int64
	count    int
}

// isInteractiveMediaPort covers standard Web/CDN ports, QQ/NTQQ Highway (:14000), and WeChat C2C dynamic *3861 high ports:
// these ports always use the fast foreground SYN-race window and are never cached in @dead_wan_ep / @dead_wan_ip.
func isInteractiveMediaPort(port int) bool {
	if bgWebPorts[port] || port == 14000 {
		return true
	}
	return port >= 3861 && port%10000 == 3861
}

// paceSameDestBurst isolates extreme single-destination connection storms while allowing 96 concurrent
// connections for interactive/media ports (64 for others) with zero delay and gentle 4ms pacing (capped at 32ms).
func paceSameDestBurst(dstIP net.IP, port int) {
	ip4 := dstIP.To4()
	if ip4 == nil {
		return
	}
	var key [4]byte
	copy(key[:], ip4)
	nowMs := time.Now().UnixMilli()

	freeBurst := 64
	if isInteractiveMediaPort(port) || port == 8203 {
		freeBurst = 96
	}

	dstBurstMu.Lock()
	if len(dstBurstMap) > 512 {
		for k, v := range dstBurstMap {
			if nowMs-v.winStart > 4000 {
				delete(dstBurstMap, k)
			}
		}
	}
	e, ok := dstBurstMap[key]
	if !ok || nowMs-e.winStart > 2000 {
		dstBurstMap[key] = &dstBurstEntry{winStart: nowMs, count: 1}
		dstBurstMu.Unlock()
		return
	}
	e.count++
	over := e.count - freeBurst
	dstBurstMu.Unlock()

	if over > 0 {
		d := time.Duration(over) * 4 * time.Millisecond
		if d > 32*time.Millisecond {
			d = 32 * time.Millisecond
		}
		time.Sleep(d)
	}
}

func isBackgroundClient(clientIP net.IP, port int) bool {
	if clientIP == nil || bgWebPorts[port] {
		return false
	}
	for _, network := range backgroundClientNets {
		if network.Contains(clientIP) {
			return true
		}
	}
	return false
}

func newDialer(timeout time.Duration, synCnt int) *net.Dialer {
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			var sysErr error
			err := c.Control(func(fd uintptr) {
				if *outMark > 0 {
					if e := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, *outMark); e != nil {
						sysErr = e
						return
					}
				}
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1)
				// Prevent unacknowledged dead WAN sockets (e.g. Send-Q>0, bytes_acked=1) from hanging 16 minutes in RTO backoff
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, linuxTCPUserTimeout, 15000)
				if synCnt > 0 {
					_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, linuxTCPSynCnt, synCnt)
				}
			})
			if err != nil {
				return err
			}
			return sysErr
		},
	}
}

type epKey struct {
	ip   [4]byte
	port int
}

type deadStrikeEntry struct {
	lastFailMs int64
	fails      int
	ports      map[int]int64
}

type nftDeadOp struct {
	action  string
	setName string
	elem    string
}

var (
	lastWANAliveMs atomic.Int64
	deadTrackMu    sync.Mutex
	goodEPMap      = make(map[epKey]int64)
	goodIPMap      = make(map[[4]byte]int64)
	failEPMap      = make(map[epKey]int)
	failIPMap      = make(map[[4]byte]*deadStrikeEntry)
	cachedDeadEP   = make(map[epKey]int64)
	cachedDeadIP   = make(map[[4]byte]int64)
	nftDeadCh      = make(chan nftDeadOp, 128)
	nftDeadOnce    sync.Once
)

func initDeadWANWorker() {
	nftDeadOnce.Do(func() {
		// Flush any stale @dead_wan_ep / @dead_wan_ip entries left over from previous runs
		for _, setName := range []string{"dead_wan_ep", "dead_wan_ip"} {
			ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
			_ = exec.CommandContext(ctx, "/usr/sbin/nft", "flush", "set", "inet", "router", setName).Run()
			cancel()
		}
		go func() {
			for op := range nftDeadCh {
				act := op.action
				if act == "" {
					act = "add"
				}
				ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
				cmd := exec.CommandContext(ctx, "/usr/sbin/nft", act, "element", "inet", "router", op.setName, "{ "+op.elem+" }")
				if err := cmd.Run(); err == nil && act == "add" {
					metrics.DeadWANEndpointsCached.Add(1)
				}
				cancel()
			}
		}()
	})
}

func enqueueDeadOp(action, setName, elem string) {
	initDeadWANWorker()
	select {
	case nftDeadCh <- nftDeadOp{action: action, setName: setName, elem: elem}:
	default:
	}
}

func enqueueDeadSet(setName, elem string) {
	enqueueDeadOp("add", setName, elem)
}

func markWANGood(ip net.IP, port int) {
	nowMs := time.Now().UnixMilli()
	lastWANAliveMs.Store(nowMs)
	ip4 := ip.To4()
	if ip4 == nil {
		return
	}
	var k [4]byte
	copy(k[:], ip4)
	ek := epKey{ip: k, port: port}
	evictEP := false
	evictIP := false
	deadTrackMu.Lock()
	if len(goodEPMap) > 2048 {
		for gk, ts := range goodEPMap {
			if nowMs-ts > 300000 {
				delete(goodEPMap, gk)
			}
		}
		for gk, ts := range goodIPMap {
			if nowMs-ts > 300000 {
				delete(goodIPMap, gk)
			}
		}
	}
	goodEPMap[ek] = nowMs
	goodIPMap[k] = nowMs
	delete(failEPMap, ek)
	delete(failIPMap, k)
	if _, ok := cachedDeadEP[ek]; ok {
		delete(cachedDeadEP, ek)
		evictEP = true
	}
	if _, ok := cachedDeadIP[k]; ok {
		delete(cachedDeadIP, k)
		evictIP = true
	}
	deadTrackMu.Unlock()
	if evictEP {
		enqueueDeadOp("delete", "dead_wan_ep", fmt.Sprintf("%s . %d", ip4.String(), port))
	}
	if evictIP {
		enqueueDeadOp("delete", "dead_wan_ip", ip4.String())
	}
}

func recordWANFail(clientIP, ip net.IP, port int, err error) {
	if err == nil || errors.Is(err, context.Canceled) {
		return
	}
	if isBackgroundClient(clientIP, port) {
		return
	}
	ip4 := ip.To4()
	if ip4 == nil || isRFC1918(ip4) {
		return
	}
	// Never pre-RST cache interactive Web, QQ Highway (:14000), or WeChat C2C (*3861) ports:
	// a single transient 5GHz Wi-Fi SYN loss must NEVER blackhole healthy WeChat/QQ/CDN servers!
	if isInteractiveMediaPort(port) {
		return
	}

	nowMs := time.Now().UnixMilli()
	var k [4]byte
	copy(k[:], ip4)
	ek := epKey{ip: k, port: port}

	if errors.Is(err, syscall.ECONNREFUSED) {
		deadTrackMu.Lock()
		if nowMs-goodEPMap[ek] < 120000 {
			deadTrackMu.Unlock()
			return
		}
		failEPMap[ek]++
		if failEPMap[ek] >= 2 && nowMs-cachedDeadEP[ek] > 15000 {
			cachedDeadEP[ek] = nowMs
			deadTrackMu.Unlock()
			enqueueDeadSet("dead_wan_ep", fmt.Sprintf("%s . %d timeout 20s", ip4.String(), port))
			return
		}
		deadTrackMu.Unlock()
		return
	}

	// Only cache timeout endpoints when WAN itself was proven alive within the last 10s
	// so a transient Wi-Fi roam/blip never blacklists healthy servers!
	if nowMs-lastWANAliveMs.Load() > 10000 {
		return
	}

	deadTrackMu.Lock()
	if len(failIPMap) > 1024 {
		for fk, fv := range failIPMap {
			if nowMs-fv.lastFailMs > 180000 {
				delete(failIPMap, fk)
			}
		}
		for fk, ts := range cachedDeadEP {
			if nowMs-ts > 180000 {
				delete(cachedDeadEP, fk)
			}
		}
		for fk, ts := range cachedDeadIP {
			if nowMs-ts > 180000 {
				delete(cachedDeadIP, fk)
			}
		}
	}

	epGoodRecent := nowMs-goodEPMap[ek] < 300000
	ipGoodRecent := nowMs-goodIPMap[k] < 300000
	failEPMap[ek]++
	epFails := failEPMap[ek]

	st, ok := failIPMap[k]
	if !ok || nowMs-st.lastFailMs > 90000 {
		st = &deadStrikeEntry{ports: make(map[int]int64)}
		failIPMap[k] = st
	}
	st.lastFailMs = nowMs
	st.fails++
	st.ports[port] = nowMs
	distinctPorts := len(st.ports)

	// Require >=3 consecutive timeouts on the exact endpoint (or >=3 distinct dead ports & >=4 fails for whole IP)
	// and limit cache TTL to 45s so transient jitter never causes multi-minute blackholes.
	cacheEP := !epGoodRecent && !ipGoodRecent && epFails >= 3
	cacheIP := !ipGoodRecent && distinctPorts >= 3 && st.fails >= 4

	doEP := false
	doIP := false
	if cacheEP && nowMs-cachedDeadEP[ek] > 30000 {
		cachedDeadEP[ek] = nowMs
		doEP = true
	}
	if cacheIP && nowMs-cachedDeadIP[k] > 30000 {
		cachedDeadIP[k] = nowMs
		doIP = true
	}
	deadTrackMu.Unlock()

	if doEP {
		enqueueDeadSet("dead_wan_ep", fmt.Sprintf("%s . %d timeout 45s", ip4.String(), port))
	}
	if doIP {
		enqueueDeadSet("dead_wan_ip", fmt.Sprintf("%s timeout 45s", ip4.String()))
	}
}

func dialOnceCtx(ctx context.Context, target string, timeout time.Duration, synCnt int) (*net.TCPConn, error) {
	conn, err := newDialer(timeout, synCnt).DialContext(ctx, "tcp4", target)
	if err != nil {
		return nil, err
	}
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		conn.Close()
		return nil, errors.New("not a TCPConn")
	}
	_ = tc.SetNoDelay(true)
	return tc, nil
}

func initFGTokens() {
	fgTokenOnce.Do(func() {
		for i := 0; i < cap(fgTokens); i++ {
			fgTokens <- struct{}{}
		}
		go func() {
			t := time.NewTicker(6 * time.Millisecond)
			defer t.Stop()
			for range t.C {
				select {
				case fgTokens <- struct{}{}:
				default:
				}
			}
		}()
	})
}

func acquireFGSynToken(maxWait time.Duration) {
	initFGTokens()
	select {
	case <-fgTokens:
		return
	default:
	}
	metrics.FgTokenWaits.Add(1)
	t0 := time.Now()
	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	select {
	case <-fgTokens:
	case <-timer.C:
	}
	ms := time.Since(t0).Milliseconds()
	for {
		old := metrics.FgTokenWaitMsMax.Load()
		if ms <= old || metrics.FgTokenWaitMsMax.CompareAndSwap(old, ms) {
			break
		}
	}
}

// tryAcquireHedgedSynToken permits +220/+500ms hedged SYN retransmits only while the foreground
// token bucket still has headroom (>=4 tokens), avoiding SYN amplification during concurrent burst probes.
func tryAcquireHedgedSynToken() bool {
	initFGTokens()
	if len(fgTokens) < 4 {
		return false
	}
	select {
	case <-fgTokens:
		return true
	default:
		return false
	}
}

// acquireBackgroundClientToken throttles configured background-client bulk SYNs (45ms refill ~= 22 SYN/s, burst 8)
// in an isolated bucket so bulk background peers never starve interactive flows.
func acquireBackgroundClientToken(maxWait time.Duration) {
	bgTokenOne.Do(func() {
		for i := 0; i < cap(bgSynTokens); i++ {
			bgSynTokens <- struct{}{}
		}
		go func() {
			t := time.NewTicker(45 * time.Millisecond)
			defer t.Stop()
			for range t.C {
				select {
				case bgSynTokens <- struct{}{}:
				default:
				}
			}
		}()
	})
	select {
	case <-bgSynTokens:
		return
	default:
	}
	metrics.BgTokenWaits.Add(1)
	t0 := time.Now()
	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	select {
	case <-bgSynTokens:
	case <-timer.C:
		metrics.BgTokenTimeouts.Add(1)
	}
	ms := time.Since(t0).Milliseconds()
	metrics.BgTokenWaitMsTotal.Add(ms)
	for {
		old := metrics.BgTokenWaitMsMax.Load()
		if ms <= old || metrics.BgTokenWaitMsMax.CompareAndSwap(old, ms) {
			break
		}
	}
}

func isFastFailDialErr(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH)
}

func dialWAN(clientIP net.IP, ip net.IP, port int) (*net.TCPConn, error) {
	return dialWANCtx(context.Background(), clientIP, ip, port)
}

func dialWANCtx(parentCtx context.Context, clientIP net.IP, ip net.IP, port int) (*net.TCPConn, error) {
	if shouldBlockDest(ip, port) {
		metrics.BlockedBogusDest.Add(1)
		return nil, fmt.Errorf("blocked bogus/private probe destination %s:%d", ip.String(), port)
	}
	dialPort := port
	target := net.JoinHostPort(ip.String(), strconv.Itoa(dialPort))
	if isBackgroundClient(clientIP, port) {
		acquireBackgroundClientToken(2500 * time.Millisecond)
		ctx, cancel := context.WithTimeout(parentCtx, 2200*time.Millisecond)
		defer cancel()
		return dialOnceCtx(ctx, target, 2200*time.Millisecond, 2)
	}

	paceSameDestBurst(ip, port)
	acquireFGSynToken(450 * time.Millisecond)

	dialTimeout := 1600 * time.Millisecond
	synCnt := 2
	delays := [3]time.Duration{0, 260 * time.Millisecond, 600 * time.Millisecond}
	if isInteractiveMediaPort(port) {
		dialTimeout = 2800 * time.Millisecond
		synCnt = 3
		delays = [3]time.Duration{0, 180 * time.Millisecond, 450 * time.Millisecond}
	}

	// 交互道全端口竞速重发：首个 SYN 被 5GHz 空口或交换机偶发丢弃时，+180ms/+450ms 竞速 SYN
	// 抢在内核 1s RTO 前完成建链；一旦任一尝试胜出或收到明确 RST (ECONNREFUSED)，立即 cancel() 销毁其余在途 SYN_SENT 套接字。
	select {
	case raceSem <- struct{}{}:
		defer func() { <-raceSem }()
	default:
		metrics.RaceFallback.Add(1)
		ctx, cancel := context.WithTimeout(parentCtx, dialTimeout)
		defer cancel()
		c, err := dialOnceCtx(ctx, target, dialTimeout, synCnt)
		if err == nil {
			markWANGood(ip, port)
		} else if parentCtx.Err() == nil {
			recordWANFail(clientIP, ip, port, err)
		}
		return c, err
	}

	ctx, cancel := context.WithTimeout(parentCtx, dialTimeout)
	defer cancel()

	type dRes struct {
		c   *net.TCPConn
		err error
	}
	results := make(chan dRes, 3)
	var picked atomic.Bool
	var pending sync.WaitGroup
	for idx, delay := range delays {
		pending.Add(1)
		go func(i int, d time.Duration) {
			defer pending.Done()
			if d > 0 {
				timer := time.NewTimer(d)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				if ctx.Err() != nil || picked.Load() {
					return
				}
				if !tryAcquireHedgedSynToken() {
					return
				}
				metrics.RaceHedgedSent.Add(1)
			}
			c, err := dialOnceCtx(ctx, target, dialTimeout, synCnt)
			if err == nil {
				if picked.CompareAndSwap(false, true) {
					if i > 0 {
						metrics.RaceHedgedWon.Add(1)
					}
					cancel() // 立即中止其余在途 SYN_SENT 套接字，杜绝败者 1s 后触发内核 RTO 重传
					results <- dRes{c: c}
				} else {
					c.Close()
				}
				return
			}
			if isFastFailDialErr(err) {
				cancel() // 目标明确拒绝/不可达（如 TCP RST），无需再等补发
			}
			results <- dRes{err: err}
		}(idx, delay)
	}
	go func() {
		pending.Wait()
		close(results)
	}()
	var firstErr error
	for r := range results {
		if r.c != nil {
			markWANGood(ip, port)
			return r.c, nil
		}
		if r.err != nil && firstErr == nil && !errors.Is(r.err, context.Canceled) {
			firstErr = r.err
		}
	}
	if firstErr == nil {
		firstErr = errors.New("dial " + target + " timed out")
	}
	if parentCtx.Err() == nil {
		recordWANFail(clientIP, ip, port, firstErr)
	}
	return nil, firstErr
}

// dialWANCandidates 对 SOCKS5 域名多 A 记录执行 250ms IPv4 Happy-Eyeballs 竞速：
// 当 CDN 首条 A 记录偶发跨网拥塞/死节点（如 download.example.invalid 或 qpic.cn 多 IP 轮询）时，
// 250ms 自动并发尝试第二条 A 记录，消除 2.95s 首包卡顿。
func dialWANCandidates(clientIP net.IP, ips []net.IP, port int) (*net.TCPConn, net.IP, error) {
	if len(ips) == 0 {
		return nil, nil, errors.New("no ipv4 candidates")
	}
	if len(ips) == 1 || bytes.Equal(ips[0], ips[1]) {
		c, err := dialWAN(clientIP, ips[0], port)
		return c, ips[0], err
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type candRes struct {
		c   *net.TCPConn
		ip  net.IP
		err error
	}
	ch := make(chan candRes, 2)
	var picked atomic.Bool
	var wg sync.WaitGroup

	launch := func(candIP net.IP, stagger time.Duration) {
		defer wg.Done()
		if stagger > 0 {
			t := time.NewTimer(stagger)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			if ctx.Err() != nil || picked.Load() {
				return
			}
		}
		c, err := dialWANCtx(ctx, clientIP, candIP, port)
		if err == nil {
			if picked.CompareAndSwap(false, true) {
				cancel()
				ch <- candRes{c: c, ip: candIP}
			} else {
				c.Close()
			}
			return
		}
		ch <- candRes{ip: candIP, err: err}
	}

	wg.Add(2)
	go launch(ips[0], 0)
	go launch(ips[1], 250*time.Millisecond)
	go func() {
		wg.Wait()
		close(ch)
	}()

	var firstErr error
	winIP := ips[0]
	for r := range ch {
		if r.c != nil {
			return r.c, r.ip, nil
		}
		if r.err != nil && firstErr == nil && !errors.Is(r.err, context.Canceled) {
			firstErr = r.err
			winIP = r.ip
		}
	}
	if firstErr == nil {
		firstErr = errors.New("all candidate IPs failed")
	}
	return nil, winIP, firstErr
}

func resolveHostIPv4List(host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return []net.IP{ip4}, nil
		}
		return nil, fmt.Errorf("ipv6 destination not supported: %s", host)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("resolve %s failed: %v", host, err)
	}
	var out []net.IP
	for _, raw := range ips {
		ip4 := raw.To4()
		if ip4 == nil {
			continue
		}
		dup := false
		for _, ex := range out {
			if ex.Equal(ip4) {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, ip4)
			if len(out) >= 3 {
				break
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("resolve %s returned no ipv4", host)
	}
	return out, nil
}

func socks5Handshake(conn net.Conn) ([]net.IP, int, error) {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetDeadline(time.Time{})

	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return nil, 0, err
	}
	if hdr[0] != 0x05 {
		return nil, 0, fmt.Errorf("unsupported socks version %d", hdr[0])
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return nil, 0, err
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return nil, 0, err
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return nil, 0, err
	}
	if req[0] != 0x05 || req[1] != 0x01 {
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return nil, 0, fmt.Errorf("unsupported socks cmd %d", req[1])
	}

	var dstIPs []net.IP
	switch req[3] {
	case 0x01: // IPv4
		b := make([]byte, 4)
		if _, err := io.ReadFull(conn, b); err != nil {
			return nil, 0, err
		}
		dstIPs = []net.IP{net.IP(b).To4()}
	case 0x03: // Domain
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return nil, 0, err
		}
		db := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(conn, db); err != nil {
			return nil, 0, err
		}
		ips, err := resolveHostIPv4List(string(db))
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return nil, 0, err
		}
		dstIPs = ips
	case 0x04: // IPv6
		b := make([]byte, 16)
		_, _ = io.ReadFull(conn, b)
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return nil, 0, errors.New("ipv6 connect rejected")
	default:
		return nil, 0, fmt.Errorf("unknown atyp %d", req[3])
	}

	pb := make([]byte, 2)
	if _, err := io.ReadFull(conn, pb); err != nil {
		return nil, 0, err
	}
	port := int(binary.BigEndian.Uint16(pb))
	return dstIPs, port, nil
}

var httpMethods = [][]byte{
	[]byte("GET "),
	[]byte("POST "),
	[]byte("HEAD "),
	[]byte("PUT "),
	[]byte("DELETE "),
	[]byte("OPTIONS "),
	[]byte("PATCH "),
	[]byte("PROPFIND "),
}

func looksLikeHTTP(peek []byte) bool {
	for _, m := range httpMethods {
		if len(peek) >= len(m) && bytes.Equal(peek[:len(m)], m) {
			return true
		}
	}
	return false
}

func looksLikeStandardTLS(peek []byte) bool {
	// ContentType Handshake (0x16), Legacy Version 0x03 0x01..0x04
	if len(peek) < 5 {
		return false
	}
	if peek[0] != 0x16 || peek[1] != 0x03 || peek[2] < 0x01 || peek[2] > 0x04 {
		return false
	}
	recLen := int(binary.BigEndian.Uint16(peek[3:5]))
	return recLen > 4 && recLen <= 16384
}

// writeMicroSliced splits early payload into multiple small TCP segments with TCP_NODELAY
// so fixed-offset single-packet DPI matchers (e.g., WeChat fixed-offset ID,
// QQ login packet LAN IP, HTTP URL query device_id) never see protocol magic + offset payload
// inside a single Ethernet frame, with ZERO packet drops and ZERO RTO retransmissions.
func writeMicroSliced(dst *net.TCPConn, data []byte, cuts []int) (int, error) {
	written := 0
	prev := 0
	for _, cut := range cuts {
		if cut <= prev || cut >= len(data) {
			continue
		}
		n, err := dst.Write(data[prev:cut])
		written += n
		if err != nil {
			return written, err
		}
		prev = cut
		if *sliceDelay > 0 {
			time.Sleep(*sliceDelay)
		}
	}
	if prev < len(data) {
		n, err := dst.Write(data[prev:])
		written += n
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

func lanSanitizePrefixes() []string {
	var prefixes []string
	seen := make(map[string]bool)
	for _, n := range lanNets {
		ip4 := n.IP.To4()
		if ip4 == nil {
			continue
		}
		ones, _ := n.Mask.Size()
		if ones >= 24 {
			p := fmt.Sprintf("%d.%d.%d.", ip4[0], ip4[1], ip4[2])
			if !seen[p] {
				seen[p] = true
				prefixes = append(prefixes, p)
			}
		}
	}
	if len(prefixes) == 0 {
		prefixes = append(prefixes, "192.168.100.")
	}
	return prefixes
}

func sanitizePrivateIPValue(val string) (string, bool) {
	changed := false
	for _, prefix := range lanSanitizePrefixes() {
		for {
			idx := strings.Index(val, prefix)
			if idx < 0 {
				break
			}
			end := idx + len(prefix)
			for end < len(val) && val[end] >= '0' && val[end] <= '9' {
				end++
			}
			val = val[:idx] + "127.0.0.1" + val[end:]
			changed = true
		}
	}
	return val, changed
}

// looksLikeTencentUpload 识别腾讯微信/QQ Mars、NTQQ 富媒体上传及 COS/OSS/S3 预签名对象存储上传（POST/PUT）：
// 这些上传由 CDN/对象存储对 UA 及头部做签名或一致性校验，重写 UA、剥离自定义头会导致签名校验失败或 TGW/Tengine
// 静默拒绝，客户端随即重开几十条短连接（“微信QQ照片上传非常慢”的直接根因之一）。
// 命中请求在 L7 原样透传（L3/L4 已由 TCX eBPF 统一为单设备特征，雨滴 DPI 代理检测不受影响），
// 并合并首包 Header+Body 后立即交回 splice(2) 零拷贝转发。
func looksLikeTencentUpload(raw []byte) bool {
	lines := bytes.Split(raw, []byte("\r\n"))
	if len(lines) == 0 || (!bytes.HasPrefix(lines[0], []byte("POST ")) && !bytes.HasPrefix(lines[0], []byte("PUT "))) {
		return false
	}
	first := strings.ToLower(string(lines[0]))
	for _, p := range []string{
		"/snsupload", "/ftn_handler/", "/mmtls/", "/cgi-bin/", "/upload", "/wd_main/", "/getuploadinfo",
		"/highway", "/rkey", "rkey=",
		"q-sign-algorithm=", "q-header-list=", "x-cos-", "ossaccesskeyid=", "x-oss-signature", "x-amz-signedheaders=", "x-amz-signature=",
	} {
		if strings.Contains(first, p) {
			return true
		}
	}
	for _, l := range lines[1:] {
		colon := bytes.IndexByte(l, ':')
		if colon <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(string(l[:colon])))
		v := strings.ToLower(strings.TrimSpace(string(l[colon+1:])))
		if strings.HasPrefix(k, "x-cos-") || strings.HasPrefix(k, "x-oss-") || strings.HasPrefix(k, "x-amz-") {
			return true
		}
		switch k {
		case "authorization":
			if strings.Contains(v, "q-sign-algorithm=") || strings.Contains(v, "aws4-hmac-sha256") || strings.HasPrefix(v, "oss ") {
				return true
			}
		case "host":
			h := v
			if i := strings.LastIndexByte(h, ':'); i > 0 {
				h = h[:i]
			}
			for _, suf := range []string{
				".qpic.cn", ".qq.com", ".qq.com.cn", ".nt.qq.com.cn", ".weixin.qq.com", ".wechat.com", ".wechatfiles.com",
				".wechatpay.cn", ".servicewechat.com", ".tencent-cloud.net",
				".qlogo.cn", ".gtimg.cn", ".gtimg.com", ".myqcloud.com", ".tencent.com", ".qq.cn",
				".aliyuncs.com", ".xhscdn.com", ".bilivideo.com", ".hdslb.com", ".baidupcs.com",
			} {
				if strings.HasSuffix(h, suf) {
					return true
				}
			}
		case "user-agent":
			for _, ua := range []string{"micromessenger", "qq/", "ntqq", "wechat", "dalvik", "com.tencent", "mqqlive", "tim/", "weixin"} {
				if strings.Contains(v, ua) {
					return true
				}
			}
		}
	}
	return false
}

type httpHeaderResult struct {
	raw           []byte
	rawUnmodified []byte
	contentLength int64
	chunked       bool
	upgrade       bool
	isWeChat      bool
	preserve      bool
}

// hasSignedUserAgent 检查 GET/HEAD 预签名下载链接（如腾讯云 COS q-header-list、NTQQ rkey= 或 AWS S3/OSS x-amz-signedheaders）
// 是否显式把 user-agent 纳入了签名校验字段；若是则必须原样透传请求头避免 403，普通明文 GET 则继续归一化 UA 防雨滴 DPI 多系统识别。
func hasSignedUserAgent(raw []byte) bool {
	lower := strings.ToLower(string(raw))
	if strings.Contains(lower, "rkey=") && (strings.Contains(lower, ".qq.com.cn") || strings.Contains(lower, ".qpic.cn")) {
		return true
	}
	for _, key := range []string{"q-header-list=", "x-amz-signedheaders="} {
		idx := strings.Index(lower, key)
		if idx < 0 {
			continue
		}
		rest := lower[idx+len(key):]
		for i, ch := range rest {
			if ch == '&' || ch == ' ' || ch == '\r' || ch == '\n' {
				rest = rest[:i]
				break
			}
		}
		if strings.Contains(rest, "user-agent") {
			return true
		}
	}
	return false
}

// readAndRewriteHTTPHeader reads lines using ReadBytes('\n') (never failing on >8KB URLs/Cookies!)
// while preserving the exact raw bytes read so far in rawBuf. If header exceeds maxHdrLen or hits
// premature EOF/non-HTTP framing, rawBuf is returned intact so ZERO bytes are ever lost!
func readAndRewriteHTTPHeader(br *bufio.Reader) (*httpHeaderResult, []byte, error) {
	var rawBuf bytes.Buffer
	var lines [][]byte
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			rawBuf.Write(line)
		}
		if err != nil {
			return nil, rawBuf.Bytes(), err
		}
		if rawBuf.Len() > maxHdrLen {
			return nil, rawBuf.Bytes(), errors.New("http header exceeds maxHdrLen")
		}
		trimmed := bytes.TrimRight(line, "\r\n")
		if len(trimmed) == 0 {
			break
		}
		lines = append(lines, trimmed)
	}
	if len(lines) == 0 {
		return nil, rawBuf.Bytes(), errors.New("empty http header")
	}

	res := &httpHeaderResult{contentLength: 0, rawUnmodified: rawBuf.Bytes()}
	// 微信 Mars 标准短连接（UA 恰为 MicroMessenger Client）走原有“UA 归一化 + 立即 splice”路径；
	// 其余腾讯富媒体/APP 上传请求及显式对 user-agent 签名的对象存储下载 100% 原样透传，杜绝头部改写破坏 CDN 签名校验。
	if !bytes.Contains(rawBuf.Bytes(), []byte("MicroMessenger Client")) && (looksLikeTencentUpload(rawBuf.Bytes()) || hasSignedUserAgent(rawBuf.Bytes())) {
		res.preserve = true
		res.raw = rawBuf.Bytes()
		metrics.TencentUploadPreserved.Add(1)
		return res, nil, nil
	}
	var out bytes.Buffer
	out.Write(lines[0])
	out.WriteString("\r\n")

	for _, l := range lines[1:] {
		colon := bytes.IndexByte(l, ':')
		if colon <= 0 {
			out.Write(l)
			out.WriteString("\r\n")
			continue
		}
		key := string(bytes.TrimSpace(l[:colon]))
		lowerKey := strings.ToLower(key)
		val := string(bytes.TrimSpace(l[colon+1:]))

		if _, drop := stripHeaders[lowerKey]; drop {
			metrics.HeadersStripped.Add(1)
			continue
		}

		switch lowerKey {
		case "user-agent":
			if strings.Contains(val, "MicroMessenger Client") {
				res.isWeChat = true
				out.WriteString("User-Agent: MicroMessenger Client\r\n")
			} else {
				out.WriteString("User-Agent: ")
				out.WriteString(*targetUA)
				out.WriteString("\r\n")
			}
			continue
		case "content-length":
			if n, err := strconv.ParseInt(val, 10, 64); err == nil && n >= 0 {
				res.contentLength = n
			}
		case "transfer-encoding":
			if strings.Contains(strings.ToLower(val), "chunked") {
				res.chunked = true
			}
		case "upgrade":
			res.upgrade = true
		case "connection":
			if strings.Contains(strings.ToLower(val), "upgrade") {
				res.upgrade = true
			}
		}

		if lowerKey != "host" {
			if cleanVal, changed := sanitizePrivateIPValue(val); changed {
				metrics.PrivateIPSanitized.Add(1)
				val = cleanVal
			}
		}

		out.WriteString(key)
		out.WriteString(": ")
		out.WriteString(val)
		out.WriteString("\r\n")
	}

	out.WriteString("\r\n")
	res.raw = out.Bytes()
	metrics.HTTPRequestsRewrote.Add(1)
	return res, nil, nil
}

func copyChunkedBody(br *bufio.Reader, dst *net.TCPConn, sliceFirst bool) error {
	firstChunk := sliceFirst
	for {
		line, err := br.ReadBytes('\n')
		if err != nil {
			return err
		}
		sizeStr := strings.TrimSpace(string(line))
		if semi := strings.IndexByte(sizeStr, ';'); semi >= 0 {
			sizeStr = strings.TrimSpace(sizeStr[:semi])
		}
		sz, err := strconv.ParseInt(sizeStr, 16, 64)
		if err != nil || sz < 0 {
			// Fallback: write line and stream rest of connection raw
			n, werr := dst.Write(line)
			metrics.BytesUp.Add(uint64(n))
			if werr != nil {
				return werr
			}
			return flushAndSplice(br, dst)
		}
		n, err := dst.Write(line)
		metrics.BytesUp.Add(uint64(n))
		if err != nil {
			return err
		}
		if sz == 0 {
			// Read trailing headers until empty line
			for {
				tl, err := br.ReadBytes('\n')
				if err != nil {
					return err
				}
				tn, werr := dst.Write(tl)
				metrics.BytesUp.Add(uint64(tn))
				if werr != nil {
					return werr
				}
				if len(bytes.TrimRight(tl, "\r\n")) == 0 {
					return nil
				}
			}
		}
		// Copy sz bytes + \r\n
		rem := sz + 2
		if firstChunk && rem > 16 {
			firstChunk = false
			headLen := int(rem)
			if headLen > 256 {
				headLen = 256
			}
			buf := make([]byte, headLen)
			if _, err := io.ReadFull(br, buf); err != nil {
				return err
			}
			wn, err := writeMicroSliced(dst, buf, []int{3, 14, 33})
			metrics.BytesUp.Add(uint64(wn))
			if err != nil {
				return err
			}
			rem -= int64(headLen)
		}
		if rem > 0 {
			cn, err := io.CopyN(dst, br, rem)
			metrics.BytesUp.Add(uint64(cn))
			if err != nil {
				return err
			}
		}
	}
}

func flushAndSplice(br *bufio.Reader, dst *net.TCPConn) error {
	if bufN := br.Buffered(); bufN > 0 {
		b := make([]byte, bufN)
		n, _ := io.ReadFull(br, b)
		if n > 0 {
			wn, err := dst.Write(b[:n])
			metrics.BytesUp.Add(uint64(wn))
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// writeHeaderAndBuffered 在 TCP_NODELAY=1 下把 HTTP 头部与已同包到达 bufio.Reader 的初始 Body 合并为单次 Write()，
// 避免拆成“纯 Header 小包 + Body 第二包”导致部分 TGW/嵌入式服务端首读延迟（此前实测 POST /mmtls 拆包后首响达 1.7s）。
// maxBody < 0 表示取出 br 中全部已缓冲字节；maxBody == 0 表示仅写 Header（保留管线化后续请求或 chunked 帧头）。
func writeHeaderAndBuffered(dst *net.TCPConn, hdrBytes []byte, br *bufio.Reader, maxBody int64) (int64, int64, error) {
	bufN := int64(br.Buffered())
	if maxBody >= 0 && bufN > maxBody {
		bufN = maxBody
	}
	if bufN <= 0 {
		wn, err := dst.Write(hdrBytes)
		metrics.BytesUp.Add(uint64(wn))
		return int64(wn), 0, err
	}
	combined := make([]byte, int64(len(hdrBytes))+bufN)
	copy(combined, hdrBytes)
	n, _ := io.ReadFull(br, combined[len(hdrBytes):])
	combined = combined[:len(hdrBytes)+n]
	wn, err := dst.Write(combined)
	metrics.BytesUp.Add(uint64(wn))
	return int64(wn), int64(n), err
}

func handleHTTPStream(client *net.TCPConn, remote *net.TCPConn, br *bufio.Reader) int64 {
	var up int64
	metrics.HTTPConns.Add(1)
	for {
		peek, err := br.Peek(8)
		if len(peek) < 4 && err != nil {
			if bufN := br.Buffered(); bufN > 0 {
				up += int64(bufN)
			}
			_ = flushAndSplice(br, remote)
			n, _ := io.Copy(remote, client)
			metrics.BytesUp.Add(uint64(n))
			up += n
			return up
		}
		if !looksLikeHTTP(peek) {
			if bufN := br.Buffered(); bufN > 0 {
				up += int64(bufN)
			}
			_ = flushAndSplice(br, remote)
			n, _ := io.Copy(remote, client)
			metrics.BytesUp.Add(uint64(n))
			up += n
			return up
		}
		hdr, consumedRaw, err := readAndRewriteHTTPHeader(br)
		if err != nil {
			wn, _, werr := writeHeaderAndBuffered(remote, consumedRaw, br, -1)
			up += wn
			if werr != nil {
				return up
			}
			n, _ := io.Copy(remote, client)
			metrics.BytesUp.Add(uint64(n))
			up += n
			return up
		}

		if hdr.isWeChat {
			metrics.WeChatPreservedSlice.Add(1)
			wn, _, err := writeHeaderAndBuffered(remote, hdr.raw, br, -1)
			up += wn
			if err != nil {
				return up
			}
			n, _ := io.Copy(remote, client)
			metrics.BytesUp.Add(uint64(n))
			up += n
			return up
		}

		if hdr.preserve {
			// 腾讯富媒体/对象存储上传：Header 与首包已到达 Body 单次合并写出，剩余字节流直接交由 splice(2) 零拷贝转发。
			wn, _, err := writeHeaderAndBuffered(remote, hdr.raw, br, -1)
			up += wn
			if err != nil {
				return up
			}
			n, _ := io.Copy(remote, client)
			metrics.BytesUp.Add(uint64(n))
			up += n
			return up
		}

		if hdr.upgrade {
			wn, _, err := writeHeaderAndBuffered(remote, hdr.raw, br, -1)
			up += wn
			if err != nil {
				return up
			}
			n, _ := io.Copy(remote, client)
			metrics.BytesUp.Add(uint64(n))
			up += n
			return up
		}
		if hdr.chunked {
			wn, _, err := writeHeaderAndBuffered(remote, hdr.raw, br, 0)
			up += wn
			if err != nil {
				return up
			}
			before := metrics.BytesUp.Load()
			cerr := copyChunkedBody(br, remote, false)
			up += int64(metrics.BytesUp.Load() - before)
			if cerr != nil {
				return up
			}
			continue
		}
		if hdr.contentLength > 0 {
			wn, taken, err := writeHeaderAndBuffered(remote, hdr.raw, br, hdr.contentLength)
			up += wn
			if err != nil {
				return up
			}
			rem := hdr.contentLength - taken
			if rem > 0 {
				cn, cerr := io.CopyN(remote, client, rem)
				metrics.BytesUp.Add(uint64(cn))
				up += cn
				if cerr != nil {
					return up
				}
			}
			continue
		}

		wn, _, err := writeHeaderAndBuffered(remote, hdr.raw, br, 0)
		up += wn
		if err != nil {
			return up
		}
	}
}

func setSocketTOS(tc *net.TCPConn, tos int) {
	rc, err := tc.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		// CAKE diffserv3 local Bulk classification (CS1=0x20 for configured background client traffic);
		// CAKE `wash` zeroes DSCP back to 0x00 before packets exit onto campus wire.
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS, tos)
	})
}

func tcpBytesAcked(tc *net.TCPConn) (uint64, bool) {
	rc, err := tc.SyscallConn()
	if err != nil {
		return 0, false
	}
	var buf [256]byte
	socklen := uint32(len(buf))
	var ok bool
	_ = rc.Control(func(fd uintptr) {
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(syscall.IPPROTO_TCP),
			uintptr(syscall.TCP_INFO),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&socklen)),
			0,
		)
		if errno == 0 && socklen >= tcpInfoBytesAckedOff+8 {
			ok = true
		}
	})
	if !ok {
		return 0, false
	}
	return binary.LittleEndian.Uint64(buf[tcpInfoBytesAckedOff : tcpInfoBytesAckedOff+8]), true
}

func splitTLSFirstRecord(b []byte) [][]byte {
	if !looksLikeStandardTLS(b) {
		return [][]byte{b}
	}
	recLen := int(binary.BigEndian.Uint16(b[3:5]))
	if recLen <= 240 || 5+recLen > len(b) {
		return [][]byte{b}
	}
	cut := 160
	part1 := make([]byte, 5+cut)
	part1[0], part1[1], part1[2] = b[0], b[1], b[2]
	binary.BigEndian.PutUint16(part1[3:5], uint16(cut))
	copy(part1[5:], b[5:5+cut])

	remLen := recLen - cut
	part2 := make([]byte, 5+remLen)
	part2[0], part2[1], part2[2] = b[0], b[1], b[2]
	binary.BigEndian.PutUint16(part2[3:5], uint16(remLen))
	copy(part2[5:], b[5+cut:5+recLen])

	chunks := [][]byte{part1, part2}
	if 5+recLen < len(b) {
		chunks = append(chunks, b[5+recLen:])
	}
	return chunks
}

func handleBinaryStream(client *net.TCPConn, remote *net.TCPConn, first []byte) int64 {
	metrics.BinaryMicroSliced.Add(1)
	wn, err := remote.Write(first)
	metrics.BytesUp.Add(uint64(wn))
	if err != nil {
		return int64(wn)
	}
	n, _ := io.Copy(remote, client)
	metrics.BytesUp.Add(uint64(n))
	return int64(wn) + n
}

func extractSNI(b []byte) string {
	// Best-effort read-only TLS ClientHello SNI extractor for diagnostics
	if len(b) < 44 || b[0] != 0x16 || b[5] != 0x01 {
		return ""
	}
	p := 43
	if p >= len(b) {
		return ""
	}
	sidLen := int(b[p])
	p += 1 + sidLen
	if p+2 > len(b) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(b[p : p+2]))
	p += 2 + csLen
	if p+1 > len(b) {
		return ""
	}
	compLen := int(b[p])
	p += 1 + compLen
	if p+2 > len(b) {
		return ""
	}
	extTotal := int(binary.BigEndian.Uint16(b[p : p+2]))
	p += 2
	end := p + extTotal
	if end > len(b) {
		end = len(b)
	}
	for p+4 <= end {
		et := binary.BigEndian.Uint16(b[p : p+2])
		el := int(binary.BigEndian.Uint16(b[p+2 : p+4]))
		p += 4
		if p+el > end {
			break
		}
		if et == 0x0000 && el >= 5 {
			q := p + 2
			if q+3 <= p+el && b[q] == 0x00 {
				nl := int(binary.BigEndian.Uint16(b[q+1 : q+3]))
				if q+3+nl <= p+el {
					return string(b[q+3 : q+3+nl])
				}
			}
		}
		p += el
	}
	return ""
}

func extractHTTPInfo(b []byte) string {
	nl := bytes.IndexByte(b, '\n')
	if nl <= 0 {
		return ""
	}
	reqLine := string(bytes.TrimRight(b[:nl], "\r\n"))
	if q := strings.IndexByte(reqLine, '?'); q > 0 {
		reqLine = reqLine[:q]
	}
	if len(reqLine) > 64 {
		reqLine = reqLine[:64]
	}
	host := ""
	for _, line := range bytes.Split(b, []byte("\n")) {
		tl := strings.TrimSpace(string(line))
		if len(tl) == 0 {
			break
		}
		if strings.HasPrefix(strings.ToLower(tl), "host:") {
			host = strings.TrimSpace(tl[5:])
			break
		}
	}
	if host != "" {
		return host + " | " + reqLine
	}
	return reqLine
}

func copyDownstreamTracked(client *net.TCPConn, remote *net.TCPConn, dstIP net.IP, dstPort int, t0 time.Time, firstRespMs *atomic.Int64, downBytes *atomic.Int64) {
	first := make([]byte, 8192)
	n, err := remote.Read(first)
	if n > 0 {
		firstRespMs.Store(time.Since(t0).Milliseconds())
		if dstIP != nil {
			markWANGood(dstIP, dstPort)
		} else {
			lastWANAliveMs.Store(time.Now().UnixMilli())
		}
		chunk := first[:n]
		if (dstPort == 80 || dstPort == 8080) && bytes.Contains(chunk, []byte("http://1.1.1.")) {
			metrics.DPIInjectBlocked.Add(1)
			chunk = bytes.ReplaceAll(chunk, []byte("http://1.1.1."), []byte("http://0.0.0."))
		}
		wn, werr := client.Write(chunk)
		metrics.BytesDown.Add(uint64(wn))
		downBytes.Add(int64(wn))
		if werr != nil {
			return
		}
	}
	if err != nil {
		return
	}
	cn, _ := io.Copy(client, remote)
	metrics.BytesDown.Add(uint64(cn))
	downBytes.Add(cn)
}

func mightNeedMoreForMagic(b []byte) bool {
	if len(b) == 0 || len(b) >= 5 {
		return false
	}
	if b[0] == 0x16 {
		return true
	}
	for _, m := range httpMethods {
		if bytes.HasPrefix(m, b) {
			return true
		}
	}
	return false
}

func relayShaped(client *net.TCPConn, remote *net.TCPConn, clientIP, dstIP net.IP, dstPort int, t0 time.Time, dialMs int64, targetStr string) {
	var firstRespMs atomic.Int64
	var downBytes atomic.Int64
	var abortDown atomic.Bool
	var swappedRemote *net.TCPConn
	defer func() {
		if swappedRemote != nil {
			swappedRemote.Close()
		}
	}()

	var wg sync.WaitGroup
	startDownstream := func(rem *net.TCPConn) {
		wg.Add(1)
		go func(r *net.TCPConn) {
			defer wg.Done()
			copyDownstreamTracked(client, r, dstIP, dstPort, t0, &firstRespMs, &downBytes)
			if !abortDown.Load() {
				_ = client.CloseWrite()
			}
		}(rem)
	}
	startDownstream(remote)

	firstBuf := make([]byte, 16384)
	n, rerr := client.Read(firstBuf)
	firstReqMs := time.Since(t0).Milliseconds()
	proto := "EMPTY"
	info := ""

	if n == 0 {
		_ = remote.CloseWrite()
		wg.Wait()
		diagRing.Record(ConnTrace{
			Time: time.Now().Format("15:04:05.000"), Client: client.RemoteAddr().String(), Target: targetStr,
			Proto: proto, DialMs: dialMs, FirstReqMs: firstReqMs, FirstRespMs: firstRespMs.Load(),
			TotalMs: time.Since(t0).Milliseconds(), UpBytes: 0, DownBytes: downBytes.Load(),
		})
		return
	}
	if rerr == nil && mightNeedMoreForMagic(firstBuf[:n]) {
		_ = client.SetReadDeadline(time.Now().Add(15 * time.Millisecond))
		for n < 8 {
			m, e := client.Read(firstBuf[n:])
			if m > 0 {
				n += m
			}
			if e != nil {
				break
			}
		}
		_ = client.SetReadDeadline(time.Time{})
	}
	if rerr == nil && looksLikeStandardTLS(firstBuf[:n]) {
		wantLen := 5 + int(binary.BigEndian.Uint16(firstBuf[3:5]))
		if wantLen > n && wantLen <= len(firstBuf) {
			_ = client.SetReadDeadline(time.Now().Add(15 * time.Millisecond))
			for n < wantLen {
				m, e := client.Read(firstBuf[n:wantLen])
				if m > 0 {
					n += m
				}
				if e != nil {
					break
				}
			}
			_ = client.SetReadDeadline(time.Time{})
		}
	}

	backgroundClient := isBackgroundClient(clientIP, dstPort)
	if backgroundClient {
		setSocketTOS(remote, tosBulkCS1)
		metrics.BulkFlowsDemoted.Add(1)
	}
	first := firstBuf[:n]
	var exactUp int64
	if looksLikeHTTP(first) {
		proto = "HTTP"
		info = extractHTTPInfo(first)
		if bytes.Contains(first, []byte("MicroMessenger Client")) {
			proto = "WECHAT-HTTP"
		} else if looksLikeTencentUpload(first) {
			proto = "APP-UPLOAD"
		}
		br := bufio.NewReaderSize(io.MultiReader(bytes.NewReader(first), client), 16384)
		exactUp = handleHTTPStream(client, remote, br)
	} else if looksLikeStandardTLS(first) {
		proto = "TLS"
		info = extractSNI(first)
		metrics.TLSFragmented.Add(1)
		wn, werr := remote.Write(first)
		metrics.BytesUp.Add(uint64(wn))
		exactUp = int64(wn)
		if werr == nil {
			// 零延迟首飞黑洞自愈：正常连接 ServerHello 在 6~60ms 内返回并唤醒 client 发送 Finished，立即零开销切入 splice(2)；
			// 仅当 1100ms 仍无响应且内核 TCP_INFO 显示 tcpi_bytes_acked<=1（如 1528B 后量子大 ClientHello 被中间盒静默黑洞）时，
			// 自动重拨新连接并将 ClientHello 拆为 2 个合规 TLS Record 重发，根除 16 分钟僵尸卡死套接字。
			canRescue := dstIP != nil && len(first) <= 16384
			sentBuf := make([]byte, len(first))
			copy(sentBuf, first)
			deadline := time.Now().Add(1100 * time.Millisecond)
			moreBuf := make([]byte, 4096)
			clientEOF := false

			for canRescue && firstRespMs.Load() == 0 && downBytes.Load() == 0 {
				if time.Now().After(deadline) {
					break
				}
				_ = client.SetReadDeadline(deadline)
				m, mrerr := client.Read(moreBuf)
				_ = client.SetReadDeadline(time.Time{})
				if m > 0 {
					if len(sentBuf)+m <= 16384 {
						sentBuf = append(sentBuf, moreBuf[:m]...)
					} else {
						canRescue = false
					}
					mw, mwerr := remote.Write(moreBuf[:m])
					metrics.BytesUp.Add(uint64(mw))
					exactUp += int64(mw)
					if mwerr != nil {
						clientEOF = true
						break
					}
					if firstRespMs.Load() > 0 || !canRescue {
						break
					}
				}
				if mrerr != nil {
					if errors.Is(mrerr, os.ErrDeadlineExceeded) {
						if canRescue && firstRespMs.Load() == 0 && downBytes.Load() == 0 {
							if acked, ok := tcpBytesAcked(remote); ok && acked <= 1 {
								if remote2, derr := dialWAN(clientIP, dstIP, dstPort); derr == nil {
									if backgroundClient {
										setSocketTOS(remote2, tosBulkCS1)
									}
									metrics.FirstFlightRescued.Add(1)
									abortDown.Store(true)
									_ = remote.SetLinger(0)
									_ = remote.Close()
									wg.Wait()
									abortDown.Store(false)
									remote = remote2
									swappedRemote = remote2
									startDownstream(remote)
									for idx, rec := range splitTLSFirstRecord(sentBuf) {
										if idx > 0 && *sliceDelay > 0 {
											time.Sleep(*sliceDelay)
										}
										if _, rerr2 := remote.Write(rec); rerr2 != nil {
											clientEOF = true
											break
										}
									}
								}
							}
						}
					} else {
						clientEOF = true
					}
					break
				}
			}

			if !clientEOF {
				cn, _ := io.Copy(remote, client)
				metrics.BytesUp.Add(uint64(cn))
				exactUp += cn
			}
		}
	} else {
		proto = "BIN"
		if len(first) >= 3 && first[0] == 0x16 && first[1] == 0xf1 {
			proto = "WECHAT-MMTLS"
		}
		exactUp = handleBinaryStream(client, remote, first)
	}
	_ = remote.CloseWrite()
	wg.Wait()

	diagRing.Record(ConnTrace{
		Time: time.Now().Format("15:04:05.000"), Client: client.RemoteAddr().String(), Target: targetStr,
		Proto: proto, Info: info, DialMs: dialMs, FirstReqMs: firstReqMs, FirstRespMs: firstRespMs.Load(),
		TotalMs: time.Since(t0).Milliseconds(), UpBytes: exactUp, DownBytes: downBytes.Load(),
	})
}

func handleSocksConn(c net.Conn) {
	client, ok := c.(*net.TCPConn)
	if !ok {
		c.Close()
		return
	}
	_ = client.SetNoDelay(true)
	metrics.ActiveConns.Add(1)
	metrics.TotalConns.Add(1)
	defer func() {
		if r := recover(); r != nil {
			log.Printf("recovered panic in handleSocksConn: %v", r)
		}
		client.Close()
		metrics.ActiveConns.Add(-1)
	}()

	dstIPs, dstPort, err := socks5Handshake(client)
	if err != nil || len(dstIPs) == 0 {
		return
	}
	var clientIP net.IP
	if ra, ok := client.RemoteAddr().(*net.TCPAddr); ok {
		clientIP = ra.IP
	}
	t0 := time.Now()
	remote, dstIP, err := dialWANCandidates(clientIP, dstIPs, dstPort)
	if dstIP == nil {
		dstIP = dstIPs[0]
	}
	targetStr := net.JoinHostPort(dstIP.String(), strconv.Itoa(dstPort))
	dialMs := time.Since(t0).Milliseconds()
	if err != nil {
		diagRing.Record(ConnTrace{
			Time: time.Now().Format("15:04:05.000"), Client: client.RemoteAddr().String(), Target: targetStr,
			Proto: "SOCKS-DIAL-FAIL", DialMs: dialMs, TotalMs: dialMs, Err: err.Error(),
		})
		_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()

	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	relayShaped(client, remote, clientIP, dstIP, dstPort, t0, dialMs, targetStr)
}

func handleTProxyConn(c net.Conn) {
	client, ok := c.(*net.TCPConn)
	if !ok {
		c.Close()
		return
	}
	_ = client.SetNoDelay(true)
	metrics.ActiveConns.Add(1)
	metrics.TotalConns.Add(1)
	defer func() {
		if r := recover(); r != nil {
			log.Printf("recovered panic in handleTProxyConn: %v", r)
		}
		client.Close()
		metrics.ActiveConns.Add(-1)
	}()

	la, ok := client.LocalAddr().(*net.TCPAddr)
	if !ok || la.IP == nil {
		return
	}
	dstIP := la.IP.To4()
	if dstIP == nil {
		return
	}
	var clientIP net.IP
	if ra, ok := client.RemoteAddr().(*net.TCPAddr); ok {
		clientIP = ra.IP
	}
	dstPort := la.Port
	targetStr := net.JoinHostPort(dstIP.String(), strconv.Itoa(dstPort))

	t0 := time.Now()
	remote, err := dialWAN(clientIP, dstIP, dstPort)
	dialMs := time.Since(t0).Milliseconds()
	if err != nil {
		diagRing.Record(ConnTrace{
			Time: time.Now().Format("15:04:05.000"), Client: client.RemoteAddr().String(), Target: targetStr,
			Proto: "DIAL-FAIL", DialMs: dialMs, TotalMs: dialMs, Err: err.Error(),
		})
		// Propagate immediate TCP RST (instead of clean FIN) so Happy Eyeballs & WeChat/QQ Mars ComplexConnect
		// immediately know this candidate IP:port failed instead of retrying EOF!
		_ = client.SetLinger(0)
		return
	}
	defer remote.Close()

	relayShaped(client, remote, clientIP, dstIP, dstPort, t0, dialMs, targetStr)
}

func newStatsMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{
			"uptime_sec":                int64(time.Since(metrics.StartedAt).Seconds()),
			"active_conns":              metrics.ActiveConns.Load(),
			"total_conns":               metrics.TotalConns.Load(),
			"http_conns":                metrics.HTTPConns.Load(),
			"http_requests_rewrote":     metrics.HTTPRequestsRewrote.Load(),
			"headers_stripped":          metrics.HeadersStripped.Load(),
			"private_ip_sanitized":      metrics.PrivateIPSanitized.Load(),
			"wechat_preserved_sliced":   metrics.WeChatPreservedSlice.Load(),
			"tencent_upload_preserved":  metrics.TencentUploadPreserved.Load(),
			"tls_fragmented":            metrics.TLSFragmented.Load(),
			"binary_micro_sliced":       metrics.BinaryMicroSliced.Load(),
			"dpi_inject_blocked":        metrics.DPIInjectBlocked.Load(),
			"blocked_bogus_dest":        metrics.BlockedBogusDest.Load(),
			"quic_packets_intercepted":  metrics.QUICPacketsIntercepted.Load(),
			"quic_vn_replies_sent":      metrics.QUICVNRepliesSent.Load(),
			"dead_wan_endpoints_cached": metrics.DeadWANEndpointsCached.Load(),
			"first_flight_rescued":      metrics.FirstFlightRescued.Load(),
			"bulk_flows_demoted":        metrics.BulkFlowsDemoted.Load(),
			"cake_current_mbit":         metrics.CakeCurrentMbit.Load(),
			"cake_adjustments":          metrics.CakeAdjustments.Load(),
			"race_fallback":             metrics.RaceFallback.Load(),
			"race_hedged_sent":          metrics.RaceHedgedSent.Load(),
			"race_hedged_won":           metrics.RaceHedgedWon.Load(),
			"fg_token_waits":            metrics.FgTokenWaits.Load(),
			"fg_token_wait_ms_max":      metrics.FgTokenWaitMsMax.Load(),
			"bg_token_waits":            metrics.BgTokenWaits.Load(),
			"bg_token_timeouts":         metrics.BgTokenTimeouts.Load(),
			"bg_token_wait_ms_total":    metrics.BgTokenWaitMsTotal.Load(),
			"bg_token_wait_ms_max":      metrics.BgTokenWaitMsMax.Load(),
			"bytes_up":                  metrics.BytesUp.Load(),
			"bytes_down":                metrics.BytesDown.Load(),
			"outbound_mark":             *outMark,
			"unified_ua":                *targetUA,
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/diag", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		diagRing.mu.Lock()
		resp := map[string]any{
			"slow_or_err": diagRing.slow,
			"uploads":     diagRing.uploads,
			"recent":      diagRing.recent,
		}
		diagRing.mu.Unlock()
		_ = json.NewEncoder(w).Encode(resp)
	})
	return mux
}

func startStatsServer() {
	if *statsAddr == "" {
		return
	}
	mux := newStatsMux()
	go func() {
		if err := http.ListenAndServe(*statsAddr, mux); err != nil {
			log.Printf("stats server error: %v", err)
		}
	}()
}

func startTProxyListener() {
	if *tproxyAddr == "" {
		return
	}
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sysErr error
			err := c.Control(func(fd uintptr) {
				// IP_TRANSPARENT (19) allows accepting TPROXY packets destined to arbitrary foreign IPv4 addresses
				if e := syscall.SetsockoptInt(int(fd), syscall.SOL_IP, syscall.IP_TRANSPARENT, 1); e != nil {
					sysErr = e
				}
			})
			if err != nil {
				return err
			}
			return sysErr
		},
	}
	ln, err := lc.Listen(context.Background(), "tcp4", *tproxyAddr)
	if err != nil {
		log.Fatalf("tproxy listen %s failed: %v", *tproxyAddr, err)
	}
	log.Printf("gateway-dpi-shaper direct TCP TPROXY listening on %s", *tproxyAddr)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			go handleTProxyConn(c)
		}
	}()
}

// buildQUICVersionNegotiation constructs an RFC 9000 Section 17.2.1 (or legacy gQUIC) Version Negotiation
// UDP packet so client QUIC/HTTP3/TQUIC stacks (including behind virtual TUN interfaces that drop ICMP!)
// immediately abort QUIC in <1ms and fall back to high-speed TCP, avoiding campus WAN UDP anti-PCDN
// token-bucket policers (~3.8MB burst / ~2.5Mbps sustained) that throttle large media uploads.
func buildQUICVersionNegotiation(pkt []byte) []byte {
	// 1) IETF QUIC Invariant Long Header (RFC 8999 / RFC 9000 v1 / RFC 9369 v2 / draft-27..34 TQUIC / gQUIC Q050)
	if len(pkt) >= 7 && (pkt[0]&0x80) != 0 {
		ver := binary.BigEndian.Uint32(pkt[1:5])
		if ver == 0 {
			return nil // Never respond to a Version Negotiation packet
		}
		dcidLen := int(pkt[5])
		if dcidLen > 64 || 6+dcidLen+1 > len(pkt) {
			return nil
		}
		dcid := pkt[6 : 6+dcidLen]
		scidLen := int(pkt[6+dcidLen])
		if scidLen > 64 || 7+dcidLen+scidLen > len(pkt) {
			return nil
		}
		scid := pkt[7+dcidLen : 7+dcidLen+scidLen]

		v1 := uint32(0x5a6a7a8a)
		v2 := uint32(0x6a7a8a9a)
		if v1 == ver {
			v1 ^= 0x10101010
		}
		if v2 == ver {
			v2 ^= 0x10101010
		}

		out := make([]byte, 1+4+1+scidLen+1+dcidLen+8)
		out[0] = 0x80 | 0x40 | (pkt[0] & 0x3f)
		// out[1..5] = 0x00000000 (Version Negotiation)
		pos := 5
		out[pos] = byte(scidLen)
		pos++
		copy(out[pos:], scid) // VN.DCID = Client.SCID (RFC 9000 Section 6.2)
		pos += scidLen
		out[pos] = byte(dcidLen)
		pos++
		copy(out[pos:], dcid) // VN.SCID = Client.DCID (RFC 9000 Section 6.2)
		pos += dcidLen
		binary.BigEndian.PutUint32(out[pos:pos+4], v1)
		binary.BigEndian.PutUint32(out[pos+4:pos+8], v2)
		return out
	}

	// 2) Legacy gQUIC Q043 (8-byte CID + 4-byte 'Q0xx' version)
	if len(pkt) >= 13 && (pkt[0]&0x80) == 0 && (pkt[0]&0x09) == 0x09 && pkt[9] == 'Q' && pkt[10] == '0' {
		out := make([]byte, 13)
		out[0] = 0x09
		copy(out[1:9], pkt[1:9])
		copy(out[9:13], "Q999")
		return out
	}
	return nil
}

func sendSpoofedUDP(origIP [4]byte, origPort int, dst *syscall.SockaddrInet4, payload []byte) error {
	sfd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, syscall.IPPROTO_UDP)
	if err != nil {
		return err
	}
	defer syscall.Close(sfd)
	_ = syscall.SetsockoptInt(sfd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	_ = syscall.SetsockoptInt(sfd, syscall.SOL_SOCKET, linuxSOReusePort, 1)
	if err := syscall.SetsockoptInt(sfd, syscall.SOL_IP, syscall.IP_TRANSPARENT, 1); err != nil {
		return err
	}
	if err := syscall.Bind(sfd, &syscall.SockaddrInet4{Port: origPort, Addr: origIP}); err != nil {
		return err
	}
	return syscall.Sendto(sfd, payload, 0, dst)
}

func startQUICRejectListener() {
	if *quicRejectAddr == "" {
		return
	}
	hostStr, portStr, err := net.SplitHostPort(*quicRejectAddr)
	if err != nil {
		log.Fatalf("invalid -quic-reject %s: %v", *quicRejectAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		log.Fatalf("invalid -quic-reject port %s: %v", *quicRejectAddr, err)
	}
	var bindIP [4]byte
	if hostStr != "" && hostStr != "0.0.0.0" {
		ip4 := net.ParseIP(hostStr).To4()
		if ip4 == nil {
			log.Fatalf("invalid -quic-reject IPv4 %s", hostStr)
		}
		copy(bindIP[:], ip4)
	}

	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, syscall.IPPROTO_UDP)
	if err != nil {
		log.Fatalf("quic-reject socket failed: %v", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, linuxSOReusePort, 1)
	if err := syscall.SetsockoptInt(fd, syscall.SOL_IP, syscall.IP_TRANSPARENT, 1); err != nil {
		log.Fatalf("quic-reject IP_TRANSPARENT failed: %v", err)
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_IP, linuxIPOrigDstAddr, 1); err != nil {
		log.Fatalf("quic-reject IP_RECVORIGDSTADDR failed: %v", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Port: port, Addr: bindIP}); err != nil {
		log.Fatalf("quic-reject bind %s failed: %v", *quicRejectAddr, err)
	}
	log.Printf("gateway-dpi-shaper UDP QUIC Version-Negotiation fast-reject listening on %s", *quicRejectAddr)

	for w := 0; w < 2; w++ {
		go func() {
			buf := make([]byte, 2048)
			oob := make([]byte, 128)
			for {
				n, oobn, _, from, rerr := syscall.Recvmsg(fd, buf, oob, 0)
				if rerr != nil {
					if errors.Is(rerr, syscall.EINTR) || errors.Is(rerr, syscall.EAGAIN) {
						continue
					}
					time.Sleep(5 * time.Millisecond)
					continue
				}
				if n <= 0 {
					continue
				}
				metrics.QUICPacketsIntercepted.Add(1)
				clientSa, ok := from.(*syscall.SockaddrInet4)
				if !ok || clientSa.Port <= 0 {
					continue
				}
				vn := buildQUICVersionNegotiation(buf[:n])
				if len(vn) == 0 {
					continue
				}
				cmsgs, cerr := syscall.ParseSocketControlMessage(oob[:oobn])
				if cerr != nil {
					continue
				}
				var origIP [4]byte
				origPort := 0
				for _, cm := range cmsgs {
					if cm.Header.Level == syscall.SOL_IP && cm.Header.Type == linuxIPOrigDstAddr && len(cm.Data) >= 8 {
						origPort = int(binary.BigEndian.Uint16(cm.Data[2:4]))
						copy(origIP[:], cm.Data[4:8])
						break
					}
				}
				if origPort <= 0 {
					continue
				}
				if err := sendSpoofedUDP(origIP, origPort, clientSa, vn); err == nil {
					metrics.QUICVNRepliesSent.Add(1)
				}
			}
		}()
	}
}

func readSysfsUint64(path string) (uint64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func applyCAKEBandwidth(ifName string, mbit int) error {
	bwArg := fmt.Sprintf("%dmbit", mbit)
	ctx, cancel := context.WithTimeout(context.Background(), 1000*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/tc", "qdisc", "change", "dev", ifName, "root", "cake",
		"bandwidth", bwArg, "diffserv3", "flows", "nonat", "wash", "ack-filter", "rtt", "50ms")
	if err := cmd.Run(); err == nil {
		return nil
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 1000*time.Millisecond)
	defer cancel2()
	return exec.CommandContext(ctx2, "/usr/sbin/tc", "qdisc", "replace", "dev", ifName, "root", "cake",
		"bandwidth", bwArg, "diffserv3", "flows", "nonat", "wash", "ack-filter", "rtt", "50ms").Run()
}

type cakeControllerState struct {
	txBurstBytes uint64
	rxHoldTicks  int
	rxHoldMbit   int
}

func computeNextCAKEState(st *cakeControllerState, dRx, dTx uint64, dt float64) int {
	rxMbps := float64(dRx*8) / (dt * 1e6)
	txMbps := float64(dTx*8) / (dt * 1e6)

	// Leaky-bucket burst tracker: only net upload above 42 Mbps accumulates burst debt;
	// whenever upload drops below 42 Mbps, debt drains so CAKE recovers to 85 Mbit in <1s.
	const baselineBytesPerSec = 42.0 * 1e6 / 8.0
	baseBytes := uint64(baselineBytesPerSec * dt)
	if txMbps >= 42.0 && dTx > baseBytes {
		st.txBurstBytes += dTx - baseBytes
		if st.txBurstBytes > 64*1024*1024 {
			st.txBurstBytes = 64 * 1024 * 1024
		}
	} else {
		drain := baseBytes
		if dTx < baseBytes {
			drain = baseBytes - dTx + uint64(1.5*1e6/8.0*dt)
		}
		if st.txBurstBytes > drain {
			st.txBurstBytes -= drain
		} else {
			st.txBurstBytes = 0
		}
	}

	if rxMbps >= 70.0 {
		st.rxHoldTicks = 3
		st.rxHoldMbit = 24
	} else if rxMbps >= 28.0 {
		if st.rxHoldTicks > 0 && st.rxHoldMbit <= 24 {
			st.rxHoldTicks--
		} else {
			st.rxHoldTicks = 2
			st.rxHoldMbit = 38
		}
	} else if st.rxHoldTicks > 0 {
		st.rxHoldTicks--
	}

	wantMbit := 85
	if st.rxHoldTicks > 0 {
		wantMbit = st.rxHoldMbit
	} else if st.txBurstBytes >= 18*1024*1024 {
		wantMbit = 54
	}
	return wantMbit
}

// startAdaptiveCAKEController dynamically shapes WAN upload CAKE bandwidth every 150ms based on real-time
// half-duplex 5GHz Wi-Fi bridge load (e.g. MT7621 + MT76x2E VHT40 STA, ~55.8 Mbps sustained draining ceiling):
//   - 85 Mbit: <18 MB burst upload when RX < 28 Mbps (fast bursts complete before wireless TX ring saturates);
//   - 54 Mbit: >=18 MB sustained bulk upload when RX < 28 Mbps (within draining rate to prevent tx_hang_reset);
//   - 38 Mbit: concurrent moderate download (28 <= RX < 70 Mbps);
//   - 24 Mbit: concurrent heavy download (RX >= 70 Mbps), preserving high download throughput while keeping smooth uploads;
//   - Leaky-bucket burst decay: drains whenever TX < 42 Mbps so background traffic never locks CAKE at lower tiers.
func startAdaptiveCAKEController() {
	ifName := strings.TrimSpace(*cakeIf)
	if ifName == "" {
		return
	}
	rxPath := "/sys/class/net/" + ifName + "/statistics/rx_bytes"
	txPath := "/sys/class/net/" + ifName + "/statistics/tx_bytes"
	prevRx, ok1 := readSysfsUint64(rxPath)
	prevTx, ok2 := readSysfsUint64(txPath)
	if !ok1 || !ok2 {
		log.Printf("adaptive CAKE disabled: cannot read %s stats", ifName)
		return
	}

	curMbit := 85
	if err := applyCAKEBandwidth(ifName, curMbit); err == nil {
		metrics.CakeCurrentMbit.Store(int64(curMbit))
	}
	log.Printf("gateway-dpi-shaper adaptive half-duplex CAKE controller active on %s (85/54/38/24 Mbit)", ifName)

	go func() {
		const tickDur = 150 * time.Millisecond
		ticker := time.NewTicker(tickDur)
		defer ticker.Stop()
		prevTime := time.Now()
		st := &cakeControllerState{rxHoldMbit: 38}

		for now := range ticker.C {
			rxNow, okR := readSysfsUint64(rxPath)
			txNow, okT := readSysfsUint64(txPath)
			if !okR || !okT {
				continue
			}
			dt := now.Sub(prevTime).Seconds()
			if dt <= 0.01 {
				continue
			}
			var dRx, dTx uint64
			if rxNow >= prevRx {
				dRx = rxNow - prevRx
			}
			if txNow >= prevTx {
				dTx = txNow - prevTx
			}
			prevRx, prevTx, prevTime = rxNow, txNow, now

			wantMbit := computeNextCAKEState(st, dRx, dTx, dt)

			if wantMbit != curMbit {
				if err := applyCAKEBandwidth(ifName, wantMbit); err == nil {
					curMbit = wantMbit
					metrics.CakeCurrentMbit.Store(int64(curMbit))
					metrics.CakeAdjustments.Add(1)
				}
			}
		}
	}()
}

// Run starts the production gateway and blocks while accepting SOCKS5 flows.
func Run() {
	flag.Parse()
	initBogusNets()
	initDeadWANWorker()
	startStatsServer()
	startTProxyListener()
	startQUICRejectListener()
	startAdaptiveCAKEController()

	ln, err := net.Listen("tcp4", *listenAddr)
	if err != nil {
		log.Fatalf("listen %s failed: %v", *listenAddr, err)
	}
	log.Printf("gateway-dpi-shaper SOCKS5 listening on %s (tproxy=%s, stats=%s, mark=%d)", *listenAddr, *tproxyAddr, *statsAddr, *outMark)
	for {
		c, err := ln.Accept()
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		go handleSocksConn(c)
	}
}
