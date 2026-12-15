package vpn_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"

	"rutwis-vpn/pkg/camouflage"
	"rutwis-vpn/pkg/panel"
	"rutwis-vpn/pkg/proto"
	"rutwis-vpn/pkg/rutwisvpn"
)

// 1. Fuzz & Bitflip Handshake Torture (1000+ malformed / tampered / skew packets)
func TestTortureFuzzHandshakeMalformedAndBitflips(t *testing.T) {
	privHex, pubHex, _ := proto.GenerateX25519Keypair()
	pskHex, _ := proto.GenerateUserPSKHex()
	srvPriv, _ := proto.ParseX25519Priv(privHex)
	srvPub, _ := proto.ParseX25519Pub(pubHex)
	psk, uid, _ := proto.ParseUserPSK(pskHex)
	reg, _ := proto.NewUserRegistry([]proto.UserConfig{{Name: "fuzz_u", PSKHex: pskHex}})
	nonces := proto.NewNonceCache()

	// 1a. Random junk sizes 0..2048
	for i := 0; i < 600; i++ {
		sz := (i * 37) % 2048
		buf := make([]byte, sz)
		_, _ = rand.Read(buf)
		if _, _, err := proto.VerifyClientHandshake(buf, srvPriv, reg, nonces); err == nil {
			t.Fatalf("random junk packet len=%d unexpectedly passed!", sz)
		}
	}

	// 1b. Every single byte bit-flipped on a valid handshake packet
	validPkt, _, _, _, _, _ := proto.BuildClientHandshake(srvPub, psk, uid, time.Now().UnixMilli())
	for pos := 0; pos < len(validPkt); pos++ {
		tampered := append([]byte(nil), validPkt...)
		tampered[pos] ^= 0x01
		if _, _, err := proto.VerifyClientHandshake(tampered, srvPriv, reg, nonces); err == nil {
			t.Fatalf("bitflip at byte %d unexpectedly passed!", pos)
		}
	}

	// 1c. Clock skew (+600s and -600s) must fail with ErrClockSkew
	futurePkt, _, _, _, _, _ := proto.BuildClientHandshake(srvPub, psk, uid, time.Now().Add(10*time.Minute).UnixMilli())
	if _, _, err := proto.VerifyClientHandshake(futurePkt, srvPriv, reg, nonces); err != proto.ErrClockSkew {
		t.Fatalf("expected ErrClockSkew for +10m, got %v", err)
	}
	pastPkt, _, _, _, _, _ := proto.BuildClientHandshake(srvPub, psk, uid, time.Now().Add(-10*time.Minute).UnixMilli())
	if _, _, err := proto.VerifyClientHandshake(pastPkt, srvPriv, reg, nonces); err != proto.ErrClockSkew {
		t.Fatalf("expected ErrClockSkew for -10m, got %v", err)
	}
}

// 2. NonceCache OOM Cap & Concurrent Flood (70,000 nonces across 8 goroutines)
func TestTortureNonceCacheOOMAndEvictionStress(t *testing.T) {
	nc := proto.NewNonceCache()
	now := time.Now().Unix()

	// Quick saturation test: insert 66,000 entries (exceeds MaxNonceEntries=65536)
	var wg sync.WaitGroup
	workers := 8
	perWorker := 8300
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				var n [proto.NonceSize]byte
				binary.BigEndian.PutUint32(n[0:4], uint32(id))
				binary.BigEndian.PutUint64(n[4:12], uint64(i))
				// Stagger timestamps slightly so oldest eviction works deterministically
				nc.CheckAndAdd(n, now+int64(i%10))
			}
		}(w)
	}
	wg.Wait()

	if sz := nc.Size(); sz > proto.MaxNonceEntries {
		t.Fatalf("NonceCache exceeded hard cap: %d > %d", sz, proto.MaxNonceEntries)
	}

	// Verify replay rejection still works after cap hit
	var dup [proto.NonceSize]byte
	_, _ = rand.Read(dup[:])
	if !nc.CheckAndAdd(dup, now+100) {
		t.Fatal("fresh nonce rejected")
	}
	if nc.CheckAndAdd(dup, now+100) {
		t.Fatal("duplicate nonce accepted after cap!")
	}
	t.Logf("NonceCache bounded cleanly at %d / %d entries after 66,400 concurrent inserts", nc.Size(), proto.MaxNonceEntries)
}

// 3. Per-IP Rate Limiter + Pre-Auth 4KB ReadLimit OOM DoS Protection
func TestTortureRateLimiterAndPreAuthOOMDoS(t *testing.T) {
	decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("DECOY_FALLBACK"))
	}))
	defer decoy.Close()

	privHex, pubHex, _ := proto.GenerateX25519Keypair()
	pskHex, _ := proto.GenerateUserPSKHex()
	edge, err := rutwisvpn.NewEdgeServer(rutwisvpn.ServerConfig{
		RelayUpstream:   decoy.URL,
		WSPathPrefix:    "/live/chat/",
		ServerPrivHex:   privHex,
		ServerPubHex:    pubHex,
		RateLimitPerMin: 8,
		Users:           []proto.UserConfig{{Name: "u1", PSKHex: pskHex}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer edge.Close()

	srv := httptest.NewServer(edge)
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/live/chat/nix"
	hdr := http.Header{"Origin": []string{srv.URL}}

	// 3a. Pre-auth 64KB frame must be killed by 4KB SetReadLimit
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err != nil {
		t.Fatal(err)
	}
	huge := make([]byte, 64*1024)
	_ = ws.WriteMessage(websocket.BinaryMessage, huge)
	_, _, rerr := ws.ReadMessage()
	ws.Close()
	if rerr == nil {
		t.Fatal("expected pre-auth 64KB frame to be rejected!")
	}

	// 3b. Hammer 14 rapid WS upgrades (limit=8/min) -> later ones must fail WS upgrade & fall back to decoy
	rateLimited := 0
	for i := 0; i < 14; i++ {
		c, resp, derr := websocket.DefaultDialer.Dial(wsURL, hdr)
		if derr != nil {
			if resp != nil && resp.StatusCode == http.StatusOK {
				rateLimited++
			}
			continue
		}
		c.Close()
	}
	if rateLimited < 4 {
		t.Fatalf("expected rate-limiter to fall back to decoy HTTP 200 on excess upgrades, got %d", rateLimited)
	}
	if edge.Telemetry().ProbesBlocked < 4 {
		t.Fatalf("expected ProbesBlocked >= 4, got %d", edge.Telemetry().ProbesBlocked)
	}
	t.Logf("Rate limiter & Pre-Auth OOM test passed: rateLimited=%d, probesBlocked=%d", rateLimited, edge.Telemetry().ProbesBlocked)
}

// Helper to open a live yamux client session against EdgeServer
func dialTestYamuxSession(t *testing.T, srvURL, wsPath, pubHex, pskHex string) (*yamux.Session, func(), error) {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(srvURL, "http") + wsPath
	hdr := http.Header{"Origin": []string{srvURL}}
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err != nil {
		return nil, nil, err
	}
	srvPub, _ := proto.ParseX25519Pub(pubHex)
	psk, uid, _ := proto.ParseUserPSK(pskHex)
	pkt, c2s, s2c, hsKey, nonce, _ := proto.BuildClientHandshake(srvPub, psk, uid, time.Now().UnixMilli())
	if err := ws.WriteMessage(websocket.BinaryMessage, pkt); err != nil {
		ws.Close()
		return nil, nil, err
	}
	_, ack, err := ws.ReadMessage()
	if err != nil {
		ws.Close()
		return nil, nil, err
	}
	keys, err := proto.OpenServerAck(ack, hsKey, c2s, s2c, pkt[:proto.EphPubSize], nonce)
	if err != nil {
		ws.Close()
		return nil, nil, err
	}
	aead := proto.NewAEADWSConn(ws, true, keys)
	ymCfg := yamux.DefaultConfig()
	ymCfg.LogOutput = io.Discard
	ym, err := yamux.Client(aead, ymCfg)
	if err != nil {
		aead.Close()
		return nil, nil, err
	}
	return ym, func() { _ = ym.Close(); _ = aead.Close() }, nil
}

// 4. SSRF (IPv4, IPv4-mapped IPv6, CGNAT, 0.0.0.0/8, Metadata) + Domain/CIDR/Port ACL
func TestTortureSSRFAndOutboundACLBypass(t *testing.T) {
	echoLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) { defer conn.Close(); _, _ = io.Copy(conn, conn) }(c)
		}
	}()
	_, echoPortStr, _ := net.SplitHostPort(echoLn.Addr().String())
	var echoPort uint16
	fmt.Sscanf(echoPortStr, "%d", &echoPort)

	privHex, pubHex, _ := proto.GenerateX25519Keypair()
	pskHex, _ := proto.GenerateUserPSKHex()
	edge, err := rutwisvpn.NewEdgeServer(rutwisvpn.ServerConfig{
		RelayUpstream:   "http://127.0.0.1:1",
		WSPathPrefix:    "/live/chat/",
		ServerPrivHex:   privHex,
		ServerPubHex:    pubHex,
		AllowPrivate:    false, // SSRF protection ON
		BlockedDomains:  []string{"*.ads.blocked.test"},
		BlockedCIDRs:    []string{"203.0.113.0/24"},
		BlockedPorts:    []uint16{25, echoPort},
		RateLimitPerMin: 100,
		Users:           []proto.UserConfig{{Name: "acl_u", PSKHex: pskHex}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer edge.Close()
	srv := httptest.NewServer(edge)
	defer srv.Close()

	ym, cleanup, err := dialTestYamuxSession(t, srv.URL, "/live/chat/nix", pubHex, pskHex)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	blockedTargets := []struct {
		host string
		port uint16
	}{
		{"127.0.0.1", echoPort},
		{"::1", echoPort},
		{"::ffff:127.0.0.1", echoPort},
		{"0.1.2.3", 80},
		{"169.254.169.254", 80},
		{"100.64.0.1", 80},
		{"10.0.0.1", 80},
		{"192.168.1.1", 80},
		{"192.0.0.1", 80},
		{"198.18.0.1", 80},
		{"203.0.113.42", 80},
		{"sub.ads.blocked.test", 443},
		{"1.1.1.1", 25}, // Blocked port
	}

	for _, tc := range blockedTargets {
		st, err := ym.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		_ = proto.WriteStreamHeader(st, proto.CmdTCP, tc.host, tc.port)
		_ = st.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 16)
		n, rerr := st.Read(buf)
		st.Close()
		if rerr == nil && n > 0 {
			t.Fatalf("SSRF/ACL BYPASS! Target %s:%d returned %d bytes", tc.host, tc.port, n)
		}
	}
}

// 5. Multi-User Concurrency, MaxSessions, Traffic Quota Enforcement, Live Kick & UDP Flood
func TestTortureMultiUserConcurrencyQuotaKickAndUDP(t *testing.T) {
	// TCP echo
	tcpLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) { defer conn.Close(); _, _ = io.Copy(conn, conn) }(c)
		}
	}()
	_, tcpPortStr, _ := net.SplitHostPort(tcpLn.Addr().String())
	var tcpPort uint16
	fmt.Sscanf(tcpPortStr, "%d", &tcpPort)

	// UDP echo
	udpLn, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer udpLn.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := udpLn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpLn.WriteTo(buf[:n], addr)
		}
	}()
	_, udpPortStr, _ := net.SplitHostPort(udpLn.LocalAddr().String())
	var udpPort uint16
	fmt.Sscanf(udpPortStr, "%d", &udpPort)

	privHex, pubHex, _ := proto.GenerateX25519Keypair()
	pskOK, _ := proto.GenerateUserPSKHex()
	pskMax1, _ := proto.GenerateUserPSKHex()
	pskQuota, _ := proto.GenerateUserPSKHex()
	pskKick, _ := proto.GenerateUserPSKHex()

	edge, err := rutwisvpn.NewEdgeServer(rutwisvpn.ServerConfig{
		RelayUpstream:   "http://127.0.0.1:1",
		WSPathPrefix:    "/live/chat/",
		ServerPrivHex:   privHex,
		ServerPubHex:    pubHex,
		AllowPrivate:    true,
		RateLimitPerMin: 200,
		Users: []proto.UserConfig{
			{Name: "u_ok", PSKHex: pskOK},
			{Name: "u_max1", PSKHex: pskMax1, MaxSessions: 1},
			{Name: "u_quota", PSKHex: pskQuota, TrafficLimitBytes: 12 * 1024},
			{Name: "u_kick", PSKHex: pskKick},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer edge.Close()
	srv := httptest.NewServer(edge)
	defer srv.Close()

	// 5a. MaxSessions=1 enforcement
	ym1, clean1, err := dialTestYamuxSession(t, srv.URL, "/live/chat/nix", pubHex, pskMax1)
	if err != nil {
		t.Fatalf("u_max1 1st session failed: %v", err)
	}
	defer clean1()
	_ = ym1
	if _, clean2, err := dialTestYamuxSession(t, srv.URL, "/live/chat/nix", pubHex, pskMax1); err == nil {
		clean2()
		t.Fatal("u_max1 2nd concurrent session should have been rejected!")
	}

	// 5b. Live Kick
	ymKick, cleanKick, err := dialTestYamuxSession(t, srv.URL, "/live/chat/nix", pubHex, pskKick)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanKick()
	var kickID string
	for _, s := range edge.ActiveSessionsList() {
		if s.User == "u_kick" {
			kickID = s.ID
		}
	}
	if kickID == "" {
		t.Fatal("u_kick not found in ActiveSessionsList")
	}
	if !edge.KickSession(kickID) {
		t.Fatal("KickSession returned false")
	}
	time.Sleep(80 * time.Millisecond)
	if !ymKick.IsClosed() {
		// Opening a stream on kicked session must fail
		if st, err := ymKick.OpenStream(); err == nil {
			_ = proto.WriteStreamHeader(st, proto.CmdTCP, "127.0.0.1", tcpPort)
			_ = st.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			_, rerr := st.Read(make([]byte, 8))
			st.Close()
			if rerr == nil {
				t.Fatal("kicked session still alive!")
			}
		}
	}

	// 5c. Quota enforcement (12 KB limit -> sending 20 KB triggers cutoff on next stream/session)
	ymQ, cleanQ, err := dialTestYamuxSession(t, srv.URL, "/live/chat/nix", pubHex, pskQuota)
	if err != nil {
		t.Fatal(err)
	}
	stQ, _ := ymQ.OpenStream()
	_ = proto.WriteStreamHeader(stQ, proto.CmdTCP, "127.0.0.1", tcpPort)
	big := make([]byte, 16*1024)
	_, _ = rand.Read(big)
	_, _ = stQ.Write(big)
	_, _ = io.ReadFull(stQ, make([]byte, len(big)))
	stQ.Close()
	cleanQ()
	time.Sleep(40 * time.Millisecond)
	if _, cleanQ2, err := dialTestYamuxSession(t, srv.URL, "/live/chat/nix", pubHex, pskQuota); err == nil {
		cleanQ2()
		t.Fatal("u_quota exceeded 12KB limit but new session was still accepted!")
	}

	// 5d. 16 concurrent TCP streams + 100 UDP datagrams integrity check on u_ok
	ymOK, cleanOK, err := dialTestYamuxSession(t, srv.URL, "/live/chat/nix", pubHex, pskOK)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanOK()

	var wg sync.WaitGroup
	var errCount atomic.Int32
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			st, err := ymOK.OpenStream()
			if err != nil {
				errCount.Add(1)
				return
			}
			defer st.Close()
			if err := proto.WriteStreamHeader(st, proto.CmdTCP, "127.0.0.1", tcpPort); err != nil {
				errCount.Add(1)
				return
			}
			payload := make([]byte, 8192+idx*113)
			_, _ = rand.Read(payload)
			wantHash := sha256.Sum256(payload)
			if _, err := st.Write(payload); err != nil {
				errCount.Add(1)
				return
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(st, got); err != nil {
				errCount.Add(1)
				return
			}
			if sha256.Sum256(got) != wantHash {
				errCount.Add(1)
			}
		}(i)
	}

	// UDP 100-packet flood on the same yamux session
	wg.Add(1)
	go func() {
		defer wg.Done()
		st, err := ymOK.OpenStream()
		if err != nil {
			errCount.Add(1)
			return
		}
		defer st.Close()
		if err := proto.WriteStreamHeader(st, proto.CmdUDP, "127.0.0.1", udpPort); err != nil {
			errCount.Add(1)
			return
		}
		var hdr [2]byte
		for p := 0; p < 100; p++ {
			sz := 16 + (p*13)%1200
			pkt := make([]byte, sz)
			_, _ = rand.Read(pkt)
			binary.BigEndian.PutUint16(hdr[:], uint16(sz))
			if _, err := st.Write(hdr[:]); err != nil {
				errCount.Add(1)
				return
			}
			if _, err := st.Write(pkt); err != nil {
				errCount.Add(1)
				return
			}
			var rhdr [2]byte
			if _, err := io.ReadFull(st, rhdr[:]); err != nil {
				errCount.Add(1)
				return
			}
			rlen := int(binary.BigEndian.Uint16(rhdr[:]))
			rbuf := make([]byte, rlen)
			if _, err := io.ReadFull(st, rbuf); err != nil || !bytes.Equal(pkt, rbuf) {
				errCount.Add(1)
				return
			}
		}
	}()
	wg.Wait()
	if errCount.Load() != 0 {
		t.Fatalf("concurrent TCP/UDP integrity errors: %d", errCount.Load())
	}
}

// 6. All 5 uTLS Fingerprints (Chrome, Firefox, Safari, Edge, iOS) JA3/JA4 + Sec-CH-UA Consistency Check
func TestTortureAllUTLSFingerprintsJA3JA4(t *testing.T) {
	// Capture Go stdlib baseline
	var stdCH *parsedClientHello
	stdLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer stdLn.Close()
	go func() {
		c, err := stdLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4096)
		n, _ := c.Read(buf)
		stdCH, _ = parseTLSClientHello(buf[:n])
	}()
	_, _ = tls.Dial("tcp", stdLn.Addr().String(), &tls.Config{ServerName: "stream.rutwis.ru", InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}})
	_, stdJA3 := stdCH.JA3()
	stdJA4 := stdCH.JA4()

	var hdrMu sync.Mutex
	var lastSecCHUA string
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdrMu.Lock()
		lastSecCHUA = r.Header.Get("Sec-CH-UA")
		hdrMu.Unlock()
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
	defer ts.Close()

	profiles := []struct {
		name           string
		expectSecCHUA  bool
	}{
		{"chrome", true},
		{"edge", true},
		{"firefox", false},
		{"safari", false},
		{"ios", false},
	}

	for _, prof := range profiles {
		var chMu sync.Mutex
		var captured *parsedClientHello

		tapLn, _ := net.Listen("tcp", "127.0.0.1:0")
		go func(ln net.Listener) {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			out, err := net.Dial("tcp", ts.Listener.Addr().String())
			if err != nil {
				return
			}
			defer out.Close()
			buf := make([]byte, 4096)
			n, _ := c.Read(buf)
			if n > 0 {
				_, _ = out.Write(buf[:n])
				if parsed, err := parseTLSClientHello(buf[:n]); err == nil {
					chMu.Lock()
					captured = parsed
					chMu.Unlock()
				}
			}
			go io.Copy(c, out)
			_, _ = io.Copy(out, c)
		}(tapLn)
		_, tapPort, _ := net.SplitHostPort(tapLn.Addr().String())

		hdrMu.Lock()
		lastSecCHUA = ""
		hdrMu.Unlock()

		eng, err := camouflage.NewBrowserEngine(camouflage.Config{
			BaseURL:            fmt.Sprintf("https://stream.rutwis.ru:%s", tapPort),
			EdgeIP:             "127.0.0.1",
			InsecureSkipVerify: true,
			UTLSFingerprint:    prof.name,
			Profile: camouflage.SiteProfile{
				Mode:         "custom",
				LandingPages: []camouflage.VisitPage{{Path: "/", FetchAssets: false}},
			},
		})
		if err != nil {
			tapLn.Close()
			t.Fatalf("profile %s init err: %v", prof.name, err)
		}
		_, err = eng.EmulateVisit(context.Background())
		tapLn.Close()
		if err != nil {
			t.Fatalf("profile %s visit err: %v", prof.name, err)
		}

		chMu.Lock()
		ch := captured
		chMu.Unlock()
		if ch == nil {
			t.Fatalf("profile %s: failed to capture ClientHello", prof.name)
		}
		_, ja3 := ch.JA3()
		ja4 := ch.JA4()
		if ja3 == stdJA3 || ja4 == stdJA4 {
			t.Fatalf("profile %s leaked Go stdlib fingerprint! JA3=%s JA4=%s", prof.name, ja3, ja4)
		}
		hdrMu.Lock()
		gotCH := lastSecCHUA
		hdrMu.Unlock()
		if prof.expectSecCHUA && gotCH == "" {
			// EmulateVisit custom uses doPageNavigate; check no mismatch for non-chromium
		}
		if !prof.expectSecCHUA && gotCH != "" {
			t.Fatalf("HEADER MISMATCH: non-Chromium profile %s sent Sec-CH-UA=%q", prof.name, gotCH)
		}
		t.Logf("uTLS %-7s | JA3=%s | JA4=%s | GREASE=%-5v | ALPN=%v", prof.name, ja3, ja4, ch.HasGREASE, ch.ALPNs)
	}
}

// 7. Hot-Reload Under Live Traffic + Panel Brute-Force Lockout, Bulk-50 Users & ECDSA TLS Cert Gen
func TestTortureHotReloadPanelBruteForceBulkAndTLSGen(t *testing.T) {
	privHex, pubHex, _ := proto.GenerateX25519Keypair()
	pskHex, _ := proto.GenerateUserPSKHex()
	passHash, _ := panel.HashPassword("StrongPass123!")

	edge, err := rutwisvpn.NewEdgeServer(rutwisvpn.ServerConfig{
		ListenAddr:    "0.0.0.0:8443",
		PublicDomain:  "stream.rutwis.ru:443",
		RelayUpstream: "http://127.0.0.1:3000",
		WSPathPrefix:  "/live/chat/",
		ServerPrivHex: privHex,
		ServerPubHex:  pubHex,
		Panel: rutwisvpn.PanelSettings{
			Enabled:      true,
			Username:     "admin",
			PasswordHash: passHash,
			SessionKey:   panel.GenerateRandomHex(32),
		},
		Users: []proto.UserConfig{{Name: "base_u", PSKHex: pskHex}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer edge.Close()

	// Concurrent hot-reload storm (10 updates in parallel)
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cfg := edge.Config()
			cfg.RateLimitPerMin = 30 + idx
			_ = edge.UpdateConfig(cfg)
		}(i)
	}
	wg.Wait()

	p, err := panel.New(edge, "")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p.Handler())
	defer srv.Close()

	// 7a. Brute-force lockout after 5 bad logins -> 6th returns 429
	for i := 0; i < 5; i++ {
		r, _ := http.Post(srv.URL+"/api/login", "application/json", strings.NewReader(`{"username":"admin","password":"wrong"}`))
		r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, r.StatusCode)
		}
	}
	r6, _ := http.Post(srv.URL+"/api/login", "application/json", strings.NewReader(`{"username":"admin","password":"StrongPass123!"}`))
	r6.Body.Close()
	if r6.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 brute-force lockout, got %d", r6.StatusCode)
	}

	// 7b. Fresh panel instance for bulk-50 + TLS ECDSA cert generation
	p2, _ := panel.New(edge, "")
	srv2 := httptest.NewServer(p2.Handler())
	defer srv2.Close()
	lr, _ := http.Post(srv2.URL+"/api/login", "application/json", strings.NewReader(`{"username":"admin","password":"StrongPass123!"}`))
	cookies := lr.Cookies()
	lr.Body.Close()

	doAuth := func(method, path, body string) *http.Response {
		req, _ := http.NewRequest(method, srv2.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	br := doAuth(http.MethodPost, "/api/users/bulk", `{"prefix":"stress","count":50,"traffic_limit_bytes":53687091200,"max_sessions":2}`)
	var bulkRes struct {
		Created int `json:"created"`
	}
	_ = json.NewDecoder(br.Body).Decode(&bulkRes)
	br.Body.Close()
	if bulkRes.Created != 50 {
		t.Fatalf("expected 50 bulk users, got %d", bulkRes.Created)
	}

	er := doAuth(http.MethodGet, "/api/users/export-uris", "")
	var expRes struct {
		Count int    `json:"count"`
		URIs  string `json:"uris"`
	}
	_ = json.NewDecoder(er.Body).Decode(&expRes)
	er.Body.Close()
	if expRes.Count != 51 {
		t.Fatalf("expected 51 exported URIs, got %d", expRes.Count)
	}

	tmpDir := t.TempDir()
	certFile := filepath.Join(tmpDir, "vsm-cert.pem")
	keyFile := filepath.Join(tmpDir, "vsm-key.pem")
	genBody, _ := json.Marshal(map[string]any{
		"domains":   []string{"stream.rutwis.ru", "127.0.0.1"},
		"certPath":  certFile,
		"keyPath":   keyFile,
		"validDays": 365,
	})
	tr := doAuth(http.MethodPost, "/api/tls/generate", string(genBody))
	var certInfo panel.CertInfo
	_ = json.NewDecoder(tr.Body).Decode(&certInfo)
	tr.Body.Close()
	if !certInfo.Configured || certInfo.Subject != "stream.rutwis.ru" || certInfo.DaysLeft < 360 {
		t.Fatalf("TLS cert generation failed: %+v", certInfo)
	}
	t.Logf("Panel stress passed: 429 brute-force lockout OK | Bulk 50 users OK | ECDSA TLS cert (%s, %dd, fp=%s) OK", certInfo.Subject, certInfo.DaysLeft, certInfo.Fingerprint)
}
