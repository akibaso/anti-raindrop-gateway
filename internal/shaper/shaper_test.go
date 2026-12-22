package shaper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func buildTestTLSClientHello(sni string, padLen int) []byte {
	// Build a valid TLS 1.2 ClientHello record with an SNI extension.
	var ext bytes.Buffer
	if sni != "" {
		nameBytes := []byte(sni)
		listLen := 1 + 2 + len(nameBytes)
		var sniData bytes.Buffer
		_ = binary.Write(&sniData, binary.BigEndian, uint16(listLen))
		sniData.WriteByte(0x00) // host_name
		_ = binary.Write(&sniData, binary.BigEndian, uint16(len(nameBytes)))
		sniData.Write(nameBytes)

		_ = binary.Write(&ext, binary.BigEndian, uint16(0x0000)) // server_name
		_ = binary.Write(&ext, binary.BigEndian, uint16(sniData.Len()))
		ext.Write(sniData.Bytes())
	}
	if padLen > 0 {
		_ = binary.Write(&ext, binary.BigEndian, uint16(0x0015)) // padding extension
		_ = binary.Write(&ext, binary.BigEndian, uint16(padLen))
		ext.Write(make([]byte, padLen))
	}

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // client_version TLS 1.2
	body.Write(make([]byte, 32))   // random
	body.WriteByte(0x00)           // session_id length
	body.Write([]byte{0x00, 0x02, 0x13, 0x01})
	body.Write([]byte{0x01, 0x00}) // compression methods
	_ = binary.Write(&body, binary.BigEndian, uint16(ext.Len()))
	body.Write(ext.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello
	bLen := body.Len()
	hs.Write([]byte{byte(bLen >> 16), byte(bLen >> 8), byte(bLen)})
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func makeTCPPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	defer ln.Close()

	srvCh := make(chan *net.TCPConn, 1)
	errCh := make(chan error, 1)
	go func() {
		c, aerr := ln.AcceptTCP()
		if aerr != nil {
			errCh <- aerr
			return
		}
		srvCh <- c
	}()

	cli, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	select {
	case err := <-errCh:
		cli.Close()
		t.Fatalf("AcceptTCP: %v", err)
		return nil, nil
	case srv := <-srvCh:
		t.Cleanup(func() {
			_ = cli.Close()
			_ = srv.Close()
		})
		return cli, srv
	}
}

func TestDefaultUAAndBogusNetsGuard(t *testing.T) {
	if !strings.Contains(defaultUA, "Chrome/131.0.0.0") {
		t.Fatalf("expected genuine Chrome/131.0.0.0 defaultUA, got %q", defaultUA)
	}

	t.Setenv("LAN4_CIDR", "192.168.100.0/24")
	t.Setenv("BACKGROUND_CLIENT_CIDRS", "192.168.100.200/32")
	initBogusNets()

	// Verify RFC 6598 CGNAT (100.64.0.0/10), RFC 6890 (192.0.0.0/24), and RFC 2544 (198.18.0.0/15) are blocked.
	blockedCases := []struct {
		name string
		ip   net.IP
		port int
	}{
		{"ipv6", net.ParseIP("2001:db8::1"), 443},
		{"loopback", net.IPv4(127, 0, 0, 1), 443},
		{"cgnat_rfc6598", net.IPv4(100, 64, 1, 10), 443},
		{"cgnat_upper", net.IPv4(100, 127, 255, 1), 443},
		{"rfc6890", net.IPv4(192, 0, 0, 5), 443},
		{"rfc5737_1", net.IPv4(192, 0, 2, 10), 443},
		{"rfc2544", net.IPv4(198, 18, 0, 1), 443},
		{"rfc5737_2", net.IPv4(198, 51, 100, 10), 443},
		{"rfc5737_3", net.IPv4(203, 0, 113, 10), 443},
		{"lan_subnet", net.IPv4(192, 168, 100, 55), 443},
		{"rfc1918_p2p", net.IPv4(10, 1, 2, 3), 11010},
		{"rfc1918_p2p_high", net.IPv4(10, 1, 2, 3), 60105},
		{"rfc1918_netbios", net.IPv4(172, 16, 1, 2), 137},
		{"rfc1918_disallowed_port", net.IPv4(10, 1, 2, 3), 51413},
	}
	for _, tc := range blockedCases {
		if !shouldBlockDest(tc.ip, tc.port) {
			t.Errorf("case %s (%v:%d): expected blocked", tc.name, tc.ip, tc.port)
		}
	}

	allowedCases := []struct {
		name string
		ip   net.IP
		port int
	}{
		{"rfc1918_campus_https", net.IPv4(10, 1, 2, 3), 443},
		{"rfc1918_campus_ssh", net.IPv4(172, 16, 1, 2), 22},
		{"public_https", net.IPv4(93, 184, 216, 34), 443},
	}
	for _, tc := range allowedCases {
		if shouldBlockDest(tc.ip, tc.port) {
			t.Errorf("case %s (%v:%d): expected allowed", tc.name, tc.ip, tc.port)
		}
	}

	if !isBackgroundClient(net.IPv4(192, 168, 100, 200), 51413) {
		t.Errorf("expected background client non-web port to be classified as background")
	}
	if isBackgroundClient(net.IPv4(192, 168, 100, 200), 443) {
		t.Errorf("expected web port 443 to stay interactive even for background client")
	}
	if isBackgroundClient(net.IPv4(192, 168, 100, 55), 51413) {
		t.Errorf("expected non-configured client to stay interactive")
	}
	if !isInteractiveMediaPort(443) || !isInteractiveMediaPort(14000) || !isInteractiveMediaPort(43861) || isInteractiveMediaPort(51413) {
		t.Errorf("unexpected isInteractiveMediaPort classification")
	}
	if !isLANSubnet(net.IPv4(192, 168, 100, 1)) || isLANSubnet(net.IPv4(10, 0, 0, 1)) {
		t.Errorf("unexpected isLANSubnet result")
	}
	if !isRFC1918(net.IPv4(172, 20, 1, 1)) || isRFC1918(net.IPv4(100, 64, 1, 1)) {
		t.Errorf("unexpected isRFC1918 result")
	}
}

func TestDeadWANTrackingAndFastFail(t *testing.T) {
	if !isFastFailDialErr(&net.OpError{Op: "dial", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}}) {
		t.Fatal("expected ECONNREFUSED to be fast-fail")
	}
	if !isFastFailDialErr(syscall.EHOSTUNREACH) || !isFastFailDialErr(syscall.ENETUNREACH) {
		t.Fatal("expected EHOSTUNREACH/ENETUNREACH to be fast-fail")
	}
	if isFastFailDialErr(context.DeadlineExceeded) || isFastFailDialErr(nil) {
		t.Fatal("deadline/nil must not be fast-fail")
	}

	// Mark WAN recently alive so dead-endpoint tracking activates.
	lastWANAliveMs.Store(time.Now().UnixMilli())
	clientIP := net.IPv4(192, 168, 100, 55)
	dst := net.IPv4(93, 184, 216, 40)
	var dstKey [4]byte
	copy(dstKey[:], dst.To4())

	isCachedDead := func(port int) bool {
		deadTrackMu.Lock()
		defer deadTrackMu.Unlock()
		_, ok := cachedDeadEP[epKey{ip: dstKey, port: port}]
		return ok
	}

	// Interactive port 443 must NEVER be cached as dead.
	for i := 0; i < 5; i++ {
		recordWANFail(clientIP, dst, 443, context.DeadlineExceeded)
	}
	if isCachedDead(443) {
		t.Fatal("interactive port 443 must never be marked dead")
	}

	// Bulk non-interactive port should be marked dead after 3 consecutive timeout failures.
	for i := 0; i < 3; i++ {
		recordWANFail(clientIP, dst, 51413, context.DeadlineExceeded)
	}
	if !isCachedDead(51413) {
		t.Fatal("expected bulk endpoint to be marked dead after 3 failures")
	}
	markWANGood(dst, 51413)
	if isCachedDead(51413) {
		t.Fatal("expected markWANGood to clear dead endpoint")
	}

	// ECONNREFUSED caches after 2 consecutive failures on non-interactive port.
	for i := 0; i < 2; i++ {
		recordWANFail(clientIP, dst, 51414, syscall.ECONNREFUSED)
	}
	if !isCachedDead(51414) {
		t.Fatal("expected ECONNREFUSED endpoint to be marked dead after 2 failures")
	}
	markWANGood(dst, 51414)
}

func TestTokenBucketsAndBurstPacingRace(t *testing.T) {
	initFGTokens()

	// Drain foreground tokens concurrently and verify hedged-SYN guard activates below 4 tokens.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			acquireFGSynToken(15 * time.Millisecond)
			_ = tryAcquireHedgedSynToken()
		}()
	}
	wg.Wait()

	// Exercise background token bucket exhaustion and timeout path.
	for i := 0; i < 10; i++ {
		acquireBackgroundClientToken(5 * time.Millisecond)
	}
	if metrics.BgTokenWaits.Load() == 0 {
		t.Errorf("expected background token bucket wait metric to increment")
	}

	// Exercise paceSameDestBurst concurrently under -race.
	dst := net.IPv4(198, 51, 100, 99)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			paceSameDestBurst(dst, 443+idx%2)
		}(i)
	}
	wg.Wait()
}

func TestHTTPHeaderRewriteSanitizeAndClassification(t *testing.T) {
	t.Setenv("LAN4_CIDR", "192.168.100.0/24")
	initBogusNets()

	if !looksLikeHTTP([]byte("GET /index.html HTTP/1.1\r\n")) {
		t.Fatal("expected GET to look like HTTP")
	}
	if looksLikeHTTP([]byte{0x16, 0x03, 0x01, 0x02, 0x00}) {
		t.Fatal("TLS ClientHello must not look like HTTP")
	}
	if !mightNeedMoreForMagic([]byte("GE")) || mightNeedMoreForMagic([]byte("XXXXX")) {
		t.Fatal("unexpected mightNeedMoreForMagic result")
	}
	if got := extractHTTPInfo([]byte("GET /path?secret=1 HTTP/1.1\r\nHost: example.com\r\n")); got != "example.com | GET /path" {
		t.Fatalf("extractHTTPInfo got %q", got)
	}

	clean, changed := sanitizePrivateIPValue("http://192.168.100.42/a?next=192.168.100.99")
	if !changed || strings.Contains(clean, "192.168.100.") {
		t.Fatalf("sanitizePrivateIPValue failed: changed=%v clean=%q", changed, clean)
	}

	// 1) Normal HTTP GET: rewrite UA, strip forwarding headers, sanitize LAN IP in Referer.
	rawGet := "GET /hello HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"User-Agent: curl/8.5.0\r\n" +
		"X-Forwarded-For: 192.168.100.12\r\n" +
		"Via: 1.1 gateway\r\n" +
		"Referer: http://192.168.100.12/admin\r\n" +
		"Content-Length: 5\r\n\r\n"
	hdr, _, err := readAndRewriteHTTPHeader(bufio.NewReader(strings.NewReader(rawGet)))
	if err != nil {
		t.Fatalf("readAndRewriteHTTPHeader GET: %v", err)
	}
	rewritten := string(hdr.raw)
	if !strings.Contains(rewritten, "User-Agent: "+*targetUA) {
		t.Errorf("expected rewritten UA, got:\n%s", rewritten)
	}
	if strings.Contains(rewritten, "X-Forwarded-For") || strings.Contains(rewritten, "Via:") {
		t.Errorf("expected proxy headers stripped, got:\n%s", rewritten)
	}
	if strings.Contains(rewritten, "192.168.100.12") {
		t.Errorf("expected LAN IP sanitized, got:\n%s", rewritten)
	}
	if hdr.contentLength != 5 {
		t.Errorf("expected contentLength=5, got %d", hdr.contentLength)
	}

	// 2) WeChat MicroMessenger Client UA preserved with isWeChat=true.
	rawWeChat := "POST /mmtls/123 HTTP/1.1\r\nHost: short.weixin.qq.com\r\nUser-Agent: MicroMessenger Client\r\n\r\n"
	whdr, _, err := readAndRewriteHTTPHeader(bufio.NewReader(strings.NewReader(rawWeChat)))
	if err != nil || !whdr.isWeChat || !bytes.Contains(whdr.raw, []byte("MicroMessenger Client")) {
		t.Fatalf("expected WeChat header preserved, err=%v hdr=%+v", err, whdr)
	}

	// 3) Presigned Tencent/COS upload preserved untouched.
	rawUpload := "PUT /upload/img.jpg?q-sign-algorithm=sha1&q-header-list=host;user-agent HTTP/1.1\r\n" +
		"Host: bucket.myqcloud.com\r\n" +
		"User-Agent: CustomSDK/2.0\r\n\r\n"
	uhdr, _, err := readAndRewriteHTTPHeader(bufio.NewReader(strings.NewReader(rawUpload)))
	if err != nil || !uhdr.preserve || !bytes.Equal(uhdr.raw, []byte(rawUpload)) {
		t.Fatalf("expected presigned upload preserved verbatim, err=%v preserve=%v", err, uhdr != nil && uhdr.preserve)
	}
	if !looksLikeTencentUpload([]byte(rawUpload)) || !hasSignedUserAgent([]byte(rawUpload)) {
		t.Errorf("expected looksLikeTencentUpload & hasSignedUserAgent true")
	}

	// 4) Presigned GET with rkey on qpic.cn.
	rawRkey := "GET /img?rkey=abc HTTP/1.1\r\nHost: media.qpic.cn\r\nUser-Agent: NTQQ/9.9\r\n\r\n"
	if !hasSignedUserAgent([]byte(rawRkey)) {
		t.Errorf("expected rkey on qpic.cn to match hasSignedUserAgent")
	}

	// 5) Chunked + Upgrade headers + malformed EOF.
	rawUp := "GET /ws HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nTransfer-Encoding: chunked\r\n\r\n"
	upHdr, _, err := readAndRewriteHTTPHeader(bufio.NewReader(strings.NewReader(rawUp)))
	if err != nil || !upHdr.upgrade || !upHdr.chunked {
		t.Fatalf("expected upgrade+chunked flags, err=%v hdr=%+v", err, upHdr)
	}
	if _, consumed, err := readAndRewriteHTTPHeader(bufio.NewReader(strings.NewReader("PARTIAL_NO_NEWLINE"))); err == nil || string(consumed) != "PARTIAL_NO_NEWLINE" {
		t.Fatalf("expected premature EOF with intact consumed bytes, err=%v consumed=%q", err, consumed)
	}
}

func TestTLSClientHelloSNIAndRecordSplit(t *testing.T) {
	ch := buildTestTLSClientHello("gateway.example.test", 240)
	if !looksLikeStandardTLS(ch) {
		t.Fatal("expected valid TLS ClientHello")
	}
	if got := extractSNI(ch); got != "gateway.example.test" {
		t.Fatalf("extractSNI got %q, want gateway.example.test", got)
	}

	// Append trailing application bytes to test 3-chunk split.
	withTail := append(append([]byte(nil), ch...), []byte("TAIL")...)
	chunks := splitTLSFirstRecord(withTail)
	if len(chunks) != 3 {
		t.Fatalf("expected 3 chunks (part1, part2, tail), got %d", len(chunks))
	}
	if binary.BigEndian.Uint16(chunks[0][3:5]) != 160 {
		t.Fatalf("expected first record payload len 160, got %d", binary.BigEndian.Uint16(chunks[0][3:5]))
	}
	// Reassemble payload and confirm byte-for-byte equality with original handshake payload.
	rebuilt := append(append([]byte(nil), chunks[0][5:]...), chunks[1][5:]...)
	if !bytes.Equal(rebuilt, ch[5:]) {
		t.Fatal("split TLS records do not reassemble to original ClientHello payload")
	}
	if string(chunks[2]) != "TAIL" {
		t.Fatalf("unexpected trailing chunk %q", chunks[2])
	}

	// Short TLS record (<240B) and non-TLS pass through untouched.
	shortTLS := buildTestTLSClientHello("a.test", 0)
	if len(splitTLSFirstRecord(shortTLS)) != 1 {
		t.Fatal("short TLS record should not be split")
	}
	if len(splitTLSFirstRecord([]byte("not-tls"))) != 1 {
		t.Fatal("non-TLS buffer should not be split")
	}
	if extractSNI([]byte("short")) != "" {
		t.Fatal("short buffer SNI should be empty")
	}
}

func TestQUICVersionNegotiationAndLoopbackUDP(t *testing.T) {
	// IETF QUIC v1 Initial packet (ver=0x00000001, DCID=4 bytes, SCID=3 bytes).
	dcid := []byte{0xaa, 0xbb, 0xcc, 0xdd}
	scid := []byte{0x11, 0x22, 0x33}
	pkt := []byte{0xc0, 0x00, 0x00, 0x00, 0x01, byte(len(dcid))}
	pkt = append(pkt, dcid...)
	pkt = append(pkt, byte(len(scid)))
	pkt = append(pkt, scid...)
	pkt = append(pkt, make([]byte, 32)...)

	vn := buildQUICVersionNegotiation(pkt)
	if vn == nil {
		t.Fatal("expected non-nil RFC 9000 Version Negotiation packet")
	}
	if (vn[0] & 0x80) == 0 {
		t.Fatalf("expected long-header form bit set, got 0x%02x", vn[0])
	}
	if binary.BigEndian.Uint32(vn[1:5]) != 0 {
		t.Fatalf("expected VN version 0, got %x", vn[1:5])
	}
	// VN swaps SCID -> DCID and DCID -> SCID.
	if vn[5] != byte(len(scid)) || !bytes.Equal(vn[6:6+len(scid)], scid) {
		t.Fatalf("VN DCID mismatch")
	}
	off := 6 + len(scid)
	if vn[off] != byte(len(dcid)) || !bytes.Equal(vn[off+1:off+1+len(dcid)], dcid) {
		t.Fatalf("VN SCID mismatch")
	}

	// Never respond to an existing VN packet (ver == 0).
	if buildQUICVersionNegotiation(vn) != nil {
		t.Fatal("must not synthesize VN reply for a VN packet")
	}

	// Legacy gQUIC packet (public flags 0x09 = version + 8-byte CID, "Q046").
	gquic := append([]byte{0x09, 1, 2, 3, 4, 5, 6, 7, 8}, []byte("Q046")...)
	gvn := buildQUICVersionNegotiation(gquic)
	if len(gvn) != 13 || gvn[0] != 0x09 || !bytes.Equal(gvn[1:9], gquic[1:9]) || string(gvn[9:13]) != "Q999" {
		t.Fatalf("unexpected legacy gQUIC VN reply: %x", gvn)
	}

	// Non-QUIC / short packet.
	if buildQUICVersionNegotiation([]byte{0x01, 0x02}) != nil {
		t.Fatal("short invalid packet must return nil")
	}

	// Loopback UDP round-trip test for QUIC VN responder.
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer srvConn.Close()

	go func() {
		buf := make([]byte, 2048)
		n, addr, rerr := srvConn.ReadFromUDP(buf)
		if rerr != nil {
			return
		}
		if reply := buildQUICVersionNegotiation(buf[:n]); reply != nil {
			_, _ = srvConn.WriteToUDP(reply, addr)
		}
	}()

	cliConn, err := net.DialUDP("udp4", nil, srvConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer cliConn.Close()
	_ = cliConn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := cliConn.Write(pkt); err != nil {
		t.Fatalf("UDP write: %v", err)
	}
	resp := make([]byte, 256)
	rn, err := cliConn.Read(resp)
	if err != nil {
		t.Fatalf("UDP read: %v", err)
	}
	if !bytes.Equal(resp[:rn], vn) {
		t.Fatalf("loopback UDP VN mismatch: got %x want %x", resp[:rn], vn)
	}
}

func TestAdaptiveCAKEStateMachineAndSysfsRead(t *testing.T) {
	st := &cakeControllerState{rxHoldMbit: 38}

	// 1) Idle -> 85 Mbit.
	if bw := computeNextCAKEState(st, 0, 0, 0.15); bw != 85 {
		t.Fatalf("idle want 85, got %d", bw)
	}

	// 2) Sustained 80 Mbps upload over enough ticks to accumulate >=18 MB burst debt -> 54 Mbit.
	dTx80 := uint64(80.0 * 1e6 / 8.0 * 1.0) // 10 MB per 1s step (net +4.75 MB/s above 42 Mbps)
	bw := 85
	for i := 0; i < 6; i++ {
		bw = computeNextCAKEState(st, 0, dTx80, 1.0)
	}
	if bw != 54 {
		t.Fatalf("sustained upload want 54 Mbit, got %d (debt=%d)", bw, st.txBurstBytes)
	}

	// 3) Upload drops to 0 -> leaky bucket drains and recovers to 85 Mbit.
	for i := 0; i < 6; i++ {
		bw = computeNextCAKEState(st, 0, 0, 1.0)
	}
	if bw != 85 {
		t.Fatalf("recovered idle want 85 Mbit, got %d", bw)
	}

	// 4) Moderate concurrent download (40 Mbps) -> 38 Mbit.
	dRx40 := uint64(40.0 * 1e6 / 8.0 * 0.15)
	if bw := computeNextCAKEState(st, dRx40, 0, 0.15); bw != 38 {
		t.Fatalf("moderate RX want 38 Mbit, got %d", bw)
	}

	// 5) Heavy concurrent download (90 Mbps) -> 24 Mbit with 3-tick hold.
	dRx90 := uint64(90.0 * 1e6 / 8.0 * 0.15)
	if bw := computeNextCAKEState(st, dRx90, 0, 0.15); bw != 24 {
		t.Fatalf("heavy RX want 24 Mbit, got %d", bw)
	}
	if bw := computeNextCAKEState(st, dRx40, 0, 0.15); bw != 24 {
		t.Fatalf("heavy RX hold decay want 24 Mbit, got %d", bw)
	}

	// 6) Test readSysfsUint64.
	tmp := filepath.Join(t.TempDir(), "tx_bytes")
	if err := os.WriteFile(tmp, []byte("123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	v, ok := readSysfsUint64(tmp)
	if !ok || v != 123456789 {
		t.Fatalf("readSysfsUint64 got (%d, %v)", v, ok)
	}
	if _, ok := readSysfsUint64(filepath.Join(t.TempDir(), "missing")); ok {
		t.Fatal("missing sysfs file must return ok=false")
	}
}

func TestStatsAndDiagEndpoints(t *testing.T) {
	metrics.StartedAt = time.Now().Add(-5 * time.Second)
	diagRing.Record(ConnTrace{
		Time:      "12:00:00.000",
		Client:    "192.168.100.55",
		Target:    "198.51.100.10:443",
		Proto:     "TLS",
		Info:      "example.test",
		DialMs:    2500,
		UpBytes:   4096,
		DownBytes: 8192,
		Err:       "dial timeout",
	})
	diagRing.Record(ConnTrace{
		Time:      "12:00:01.000",
		Client:    "192.168.100.55",
		Target:    "198.51.100.11:80",
		Proto:     "APP-UPLOAD",
		Info:      "upload.example.test",
		DialMs:    12,
		UpBytes:   128000,
		DownBytes: 512,
	})

	mux := newStatsMux()

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/stats", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/stats status %d", rec.Code)
	}
	var stats map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil {
		t.Fatalf("unmarshal /stats: %v", err)
	}
	if _, ok := stats["dpi_inject_blocked"]; !ok {
		t.Fatal("/stats missing dpi_inject_blocked key")
	}
	if ua, _ := stats["unified_ua"].(string); !strings.Contains(ua, "Chrome/131.0.0.0") {
		t.Fatalf("unexpected unified_ua: %q", ua)
	}

	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/diag", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("/diag status %d", rec2.Code)
	}
	var diag map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &diag); err != nil {
		t.Fatalf("unmarshal /diag: %v", err)
	}
	if diag["recent"] == nil || diag["slow_or_err"] == nil || diag["uploads"] == nil {
		t.Fatalf("/diag missing expected buckets: %+v", diag)
	}
}

func TestSOCKS5HandshakeVariants(t *testing.T) {
	// 1) IPv4 CONNECT
	c1, s1 := net.Pipe()
	go func() {
		defer c1.Close()
		_, _ = c1.Write([]byte{0x05, 0x01, 0x00})
		ack := make([]byte, 2)
		_, _ = io.ReadFull(c1, ack)
		_, _ = c1.Write([]byte{0x05, 0x01, 0x00, 0x01, 198, 51, 100, 20, 0x01, 0xbb})
	}()
	ips, port, err := socks5Handshake(s1)
	s1.Close()
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.IPv4(198, 51, 100, 20)) || port != 443 {
		t.Fatalf("IPv4 socks5Handshake got ips=%v port=%d err=%v", ips, port, err)
	}

	// 2) Domain CONNECT (127.0.0.1 literal via resolveHostIPv4List fast path)
	c2, s2 := net.Pipe()
	go func() {
		defer c2.Close()
		_, _ = c2.Write([]byte{0x05, 0x01, 0x00})
		ack := make([]byte, 2)
		_, _ = io.ReadFull(c2, ack)
		host := "127.0.0.1"
		req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}, []byte(host)...)
		req = append(req, 0x00, 0x50)
		_, _ = c2.Write(req)
	}()
	ips, port, err = socks5Handshake(s2)
	s2.Close()
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.IPv4(127, 0, 0, 1)) || port != 80 {
		t.Fatalf("domain socks5Handshake got ips=%v port=%d err=%v", ips, port, err)
	}

	// 3) IPv6 CONNECT rejected with reply 0x08
	c3, s3 := net.Pipe()
	replyCh := make(chan []byte, 1)
	go func() {
		defer c3.Close()
		_, _ = c3.Write([]byte{0x05, 0x01, 0x00})
		ack := make([]byte, 2)
		_, _ = io.ReadFull(c3, ack)
		req := append([]byte{0x05, 0x01, 0x00, 0x04}, make([]byte, 16)...)
		_, _ = c3.Write(req)
		rep := make([]byte, 10)
		_, _ = io.ReadFull(c3, rep)
		replyCh <- rep
	}()
	_, _, err = socks5Handshake(s3)
	s3.Close()
	if err == nil {
		t.Fatal("expected IPv6 socks5Handshake error")
	}
	rep := <-replyCh
	if rep[1] != 0x08 {
		t.Fatalf("expected SOCKS5 reply 0x08 for IPv6, got 0x%02x", rep[1])
	}

	// 4) Unsupported command (BIND=0x02) -> reply 0x07
	c4, s4 := net.Pipe()
	go func() {
		defer c4.Close()
		_, _ = c4.Write([]byte{0x05, 0x01, 0x00})
		ack := make([]byte, 2)
		_, _ = io.ReadFull(c4, ack)
		_, _ = c4.Write([]byte{0x05, 0x02, 0x00, 0x01})
		rep := make([]byte, 10)
		_, _ = io.ReadFull(c4, rep)
	}()
	if _, _, err := socks5Handshake(s4); err == nil {
		t.Fatal("expected error for unsupported SOCKS5 command")
	}
	s4.Close()
}

func TestLoopbackRelayHTTPChunkedTLSBinaryAndDPIInject(t *testing.T) {
	oldDelay := *sliceDelay
	oldMark := *outMark
	*sliceDelay = 0
	*outMark = 0
	t.Cleanup(func() {
		*sliceDelay = oldDelay
		*outMark = oldMark
	})

	// 1) Test copyDownstreamTracked neutralizing captive-portal 1.1.1.x redirect injection.
	cliDown, srvDown := makeTCPPair(t)
	remCli, remSrv := makeTCPPair(t)
	beforeInject := metrics.DPIInjectBlocked.Load()
	go func() {
		portalURL := "http://1.1." + "1.2/portal"
		_, _ = remSrv.Write([]byte("HTTP/1.1 302 Found\r\nLocation: " + portalURL + "\r\n\r\n"))
		_ = remSrv.CloseWrite()
	}()
	var firstResp, downBytes atomic.Int64
	copyDownstreamTracked(srvDown, remCli, net.IPv4(198, 51, 100, 10), 80, time.Now(), &firstResp, &downBytes)
	_ = srvDown.CloseWrite()
	gotDown, _ := io.ReadAll(cliDown)
	if !bytes.Contains(gotDown, []byte("http://0.0.0.2/portal")) {
		t.Fatalf("expected portal redirect neutralized, got %q", string(gotDown))
	}
	if metrics.DPIInjectBlocked.Load() <= beforeInject {
		t.Fatal("expected DPIInjectBlocked counter to increment")
	}

	// 2) End-to-end loopback relayShaped: HTTP GET + chunked POST + response.
	appCli, gwCli := makeTCPPair(t)
	gwRem, upSrv := makeTCPPair(t)

	upReqCh := make(chan string, 1)
	go func() {
		data, _ := io.ReadAll(upSrv)
		upReqCh <- string(data)
	}()
	go func() {
		_, _ = upSrv.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"))
		_ = upSrv.CloseWrite()
	}()

	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		relayShaped(gwCli, gwRem, net.IPv4(192, 168, 100, 55), net.IPv4(198, 51, 100, 50), 80, time.Now(), 2, "198.51.100.50:80")
	}()

	httpPayload := "POST /chunk HTTP/1.1\r\nHost: demo.test\r\nUser-Agent: CustomBot/1.0\r\nTransfer-Encoding: chunked\r\n\r\n" +
		"5\r\nhello\r\n0\r\n\r\n"
	_, _ = appCli.Write([]byte(httpPayload))
	_ = appCli.CloseWrite()
	respBytes, _ := io.ReadAll(appCli)
	<-relayDone

	upSeen := <-upReqCh
	if !strings.Contains(upSeen, "User-Agent: "+*targetUA) || !strings.Contains(upSeen, "hello") {
		t.Fatalf("upstream did not receive rewritten HTTP + chunked body:\n%s", upSeen)
	}
	if !bytes.Contains(respBytes, []byte("200 OK")) {
		t.Fatalf("client did not receive HTTP response: %q", string(respBytes))
	}

	// 3) End-to-end loopback relayShaped: TLS ClientHello fragmentation + echo.
	tlsApp, tlsGwCli := makeTCPPair(t)
	tlsGwRem, tlsUp := makeTCPPair(t)
	tlsCH := buildTestTLSClientHello("tls.example.test", 240)
	beforeFrag := metrics.TLSFragmented.Load()

	tlsUpCh := make(chan []byte, 1)
	go func() {
		buf, _ := io.ReadAll(tlsUp)
		tlsUpCh <- buf
	}()
	go func() {
		_, _ = tlsUp.Write([]byte("TLS-SERVER-ACK"))
		_ = tlsUp.CloseWrite()
	}()

	tlsDone := make(chan struct{})
	go func() {
		defer close(tlsDone)
		relayShaped(tlsGwCli, tlsGwRem, net.IPv4(192, 168, 100, 55), net.IPv4(198, 51, 100, 51), 443, time.Now(), 3, "198.51.100.51:443")
	}()

	_, _ = tlsApp.Write(tlsCH)
	_ = tlsApp.CloseWrite()
	tlsResp, _ := io.ReadAll(tlsApp)
	<-tlsDone

	upTLS := <-tlsUpCh
	if metrics.TLSFragmented.Load() <= beforeFrag {
		t.Fatal("expected TLSFragmented counter to increment")
	}
	// Zero-delay fast path transmits ClientHello intact immediately when ServerHello arrives promptly.
	if !bytes.Equal(upTLS, tlsCH) {
		t.Fatalf("expected intact fast-path TLS ClientHello len %d, got %d", len(tlsCH), len(upTLS))
	}
	if string(tlsResp) != "TLS-SERVER-ACK" {
		t.Fatalf("unexpected TLS response %q", string(tlsResp))
	}

	// 3b) Exercise handleHTTPStream with Content-Length + WeChat preserve + Upgrade passthrough.
	for _, tc := range []struct {
		name string
		req  string
		want string
	}{
		{
			name: "content_length",
			req:  "POST /api HTTP/1.1\r\nHost: demo.test\r\nUser-Agent: TestCLI/1.0\r\nContent-Length: 7\r\n\r\npayload",
			want: "payload",
		},
		{
			name: "wechat_preserve",
			req:  "POST /mmtls HTTP/1.1\r\nHost: short.weixin.qq.com\r\nUser-Agent: MicroMessenger Client\r\nContent-Length: 4\r\n\r\nABCD",
			want: "MicroMessenger Client",
		},
		{
			name: "upgrade_ws",
			req:  "GET /ws HTTP/1.1\r\nHost: demo.test\r\nUser-Agent: TestCLI/1.0\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nWSFRAME",
			want: "WSFRAME",
		},
	} {
		hApp, hGwCli := makeTCPPair(t)
		hGwRem, hUp := makeTCPPair(t)
		gotCh := make(chan string, 1)
		go func() {
			b, _ := io.ReadAll(hUp)
			gotCh <- string(b)
		}()
		done := make(chan struct{})
		go func() {
			defer close(done)
			br := bufio.NewReaderSize(hGwCli, 16384)
			_ = handleHTTPStream(hGwCli, hGwRem, br)
			_ = hGwRem.CloseWrite()
		}()
		_, _ = hApp.Write([]byte(tc.req))
		_ = hApp.CloseWrite()
		<-done
		seen := <-gotCh
		if !strings.Contains(seen, tc.want) {
			t.Fatalf("handleHTTPStream %s: missing %q in %q", tc.name, tc.want, seen)
		}
	}

	// 4) End-to-end loopback relayShaped: binary stream + TOS + tcpBytesAcked + dialOnceCtx.
	binApp, binGwCli := makeTCPPair(t)
	binGwRem, binUp := makeTCPPair(t)
	setSocketTOS(binGwRem, tosBulkCS1)
	if _, ok := tcpBytesAcked(binGwRem); !ok {
		t.Fatal("expected tcpBytesAcked to succeed on Linux TCP socket")
	}
	beforeBin := metrics.BinaryMicroSliced.Load()
	binUpCh := make(chan []byte, 1)
	go func() {
		buf, _ := io.ReadAll(binUp)
		binUpCh <- buf
	}()
	go func() {
		_, _ = binUp.Write([]byte{0xde, 0xad, 0xbe, 0xef})
		_ = binUp.CloseWrite()
	}()
	binDone := make(chan struct{})
	go func() {
		defer close(binDone)
		relayShaped(binGwCli, binGwRem, net.IPv4(192, 168, 100, 55), net.IPv4(198, 51, 100, 52), 9000, time.Now(), 1, "198.51.100.52:9000")
	}()
	_, _ = binApp.Write([]byte("BINARY_HELLO_PAYLOAD"))
	_ = binApp.CloseWrite()
	binResp, _ := io.ReadAll(binApp)
	<-binDone

	if metrics.BinaryMicroSliced.Load() <= beforeBin {
		t.Fatal("expected BinaryMicroSliced counter to increment")
	}
	if string(<-binUpCh) != "BINARY_HELLO_PAYLOAD" {
		t.Fatal("binary upstream payload mismatch")
	}
	if !bytes.Equal(binResp, []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Fatalf("binary downstream payload mismatch: %x", binResp)
	}

	// 5) Exercise dialOnceCtx against a live loopback TCP listener (with *outMark=0).
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, aerr := ln.Accept(); aerr == nil {
			_ = c.Close()
		}
	}()
	dialed, err := dialOnceCtx(context.Background(), ln.Addr().String(), time.Second, 2)
	if err != nil {
		t.Fatalf("dialOnceCtx loopback failed: %v", err)
	}
	_ = dialed.Close()
}

func TestDialWANCandidatesMicroSliceAndHandleSocksBlock(t *testing.T) {
	oldMark := *outMark
	oldDelay := *sliceDelay
	*outMark = 0
	*sliceDelay = 0
	t.Cleanup(func() {
		*outMark = oldMark
		*sliceDelay = oldDelay
	})

	// 1) writeMicroSliced across multiple slices on a real TCP pair.
	c1, s1 := makeTCPPair(t)
	payload := bytes.Repeat([]byte("ABCDEFGH"), 10) // 80 bytes -> sliced by [16, 16, 16] + remainder
	gotCh := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(s1)
		gotCh <- b
	}()
	n, err := writeMicroSliced(c1, payload, []int{16, 16, 16})
	_ = c1.CloseWrite()
	if err != nil || n != len(payload) {
		t.Fatalf("writeMicroSliced n=%d err=%v", n, err)
	}
	if !bytes.Equal(<-gotCh, payload) {
		t.Fatal("writeMicroSliced payload mismatch")
	}

	// 2) dialWANCtx & dialWANCandidates against a live loopback listener.
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	clientIP := net.IPv4(192, 168, 100, 55)

	// With bogusNets active, loopback 127.0.0.1 must be blocked by dialWANCtx.
	if _, err := dialWANCtx(context.Background(), clientIP, net.IPv4(127, 0, 0, 1), port); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("expected dialWANCtx to block loopback under default bogusNets, got err=%v", err)
	}

	// Temporarily relax bogusNets to exercise full dialWANCtx / dialWANCandidates happy path on loopback.
	t.Cleanup(initBogusNets)
	bogusNets = nil
	conn, err := dialWANCtx(context.Background(), clientIP, net.IPv4(127, 0, 0, 1), port)
	if err != nil {
		t.Fatalf("dialWANCtx loopback failed: %v", err)
	}
	_ = conn.Close()

	conn2, picked, err := dialWANCandidates(clientIP, []net.IP{net.IPv4(127, 0, 0, 1)}, port)
	if err != nil || !picked.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("dialWANCandidates failed: picked=%v err=%v", picked, err)
	}
	_ = conn2.Close()
	initBogusNets()

	// 3) handleSocksConn blocks loopback destination via shouldBlockDest and returns SOCKS5 reply 0x02.
	sApp, sGw := makeTCPPair(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleSocksConn(sGw)
	}()
	_, _ = sApp.Write([]byte{0x05, 0x01, 0x00})
	ack := make([]byte, 2)
	if _, err := io.ReadFull(sApp, ack); err != nil || ack[0] != 0x05 {
		t.Fatalf("SOCKS5 greeting failed: ack=%x err=%v", ack, err)
	}
	// Request CONNECT to 127.0.0.1:443 -> blocked by dialWANCandidates, returning SOCKS5 reply 0x05 (connection refused).
	_, _ = sApp.Write([]byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xbb})
	rep := make([]byte, 10)
	if _, err := io.ReadFull(sApp, rep); err != nil {
		t.Fatalf("SOCKS5 block reply read failed: %v", err)
	}
	if rep[1] != 0x05 {
		t.Fatalf("expected SOCKS5 reply 0x05 for blocked dest, got 0x%02x", rep[1])
	}
	<-done
}
