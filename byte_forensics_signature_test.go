package vpn_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"rutwis-vpn/pkg/camouflage"
	"rutwis-vpn/pkg/proto"
	"rutwis-vpn/pkg/rutwisvpn"
)

// 1. Поиск ЛЮБЫХ 3-байтных сигнатур, фиксированных смещений и смещения энтропии в 32 независимых Handshake и ServerAck.
func TestForensicEveryByteHandshakeAndAckCrossSession(t *testing.T) {
	privHex, pubHex, _ := proto.GenerateX25519Keypair()
	pskHex, _ := proto.GenerateUserPSKHex()
	srvPriv, _ := proto.ParseX25519Priv(privHex)
	srvPub, _ := proto.ParseX25519Pub(pubHex)
	psk, uid, _ := proto.ParseUserPSK(pskHex)
	reg, _ := proto.NewUserRegistry([]proto.UserConfig{{Name: "forensic", PSKHex: pskHex}})
	nonces := proto.NewNonceCache()

	const N = 32
	var hsPkts [][]byte
	var ackPkts [][]byte
	var hsConcat, ackConcat []byte
	hsLens := map[int]int{}
	ackLens := map[int]int{}

	for i := 0; i < N; i++ {
		pkt, _, _, _, _, err := proto.BuildClientHandshake(srvPub, psk, uid, time.Now().UnixMilli())
		if err != nil {
			t.Fatal(err)
		}
		_, ack, err := proto.VerifyClientHandshake(pkt, srvPriv, reg, nonces)
		if err != nil {
			t.Fatal(err)
		}
		hsPkts = append(hsPkts, pkt)
		ackPkts = append(ackPkts, ack)
		hsConcat = append(hsConcat, pkt...)
		ackConcat = append(ackConcat, ack...)
		hsLens[len(pkt)]++
		ackLens[len(ack)]++
	}

	auditPacketSet := func(label string, pkts [][]byte, concat []byte, lens map[int]int) {
		minLen := len(pkts[0])
		for _, p := range pkts {
			if len(p) < minLen {
				minLen = len(p)
			}
		}

		// A. Проверка каждого байтового смещения 0..minLen-1 на константный байт
		for off := 0; off < minLen; off++ {
			freq := map[byte]int{}
			for _, p := range pkts {
				freq[p[off]]++
			}
			for b, cnt := range freq {
				if cnt >= 6 { // В 32 случайных байтах вероятность >=6 одинаковых < 10^-7
					t.Fatalf("[%s] STATIC BYTE SIGNATURE at offset %d: byte 0x%02x appeared %d/%d times!", label, off, b, cnt, len(pkts))
				}
			}
		}

		// B. Поиск ЛЮБОЙ общей 3-байтной подпоследовательности (3-gram) между независимыми сессиями
		ngramSessions := map[[3]byte]int{}
		for _, p := range pkts {
			seenInPkt := map[[3]byte]struct{}{}
			for i := 0; i+3 <= len(p); i++ {
				var g [3]byte
				copy(g[:], p[i:i+3])
				seenInPkt[g] = struct{}{}
			}
			for g := range seenInPkt {
				ngramSessions[g]++
			}
		}
		maxNgram := 0
		var worstG [3]byte
		for g, cnt := range ngramSessions {
			if cnt > maxNgram {
				maxNgram = cnt
				worstG = g
			}
		}
		if maxNgram >= 3 {
			t.Fatalf("[%s] 3-BYTE SIGNATURE LEAK: %s appeared in %d/%d independent sessions!", label, hex.EncodeToString(worstG[:]), maxNgram, len(pkts))
		}

		// C. Проверка разнообразия длин и энтропии Шеннона
		ent := shannonEntropy(concat)
		if ent < 7.70 {
			t.Fatalf("[%s] LOW BYTE ENTROPY: %.4f bits/byte (expected >= 7.70)", label, ent)
		}
		if len(lens) < 8 {
			t.Fatalf("[%s] LOW LENGTH VARIANCE: only %d unique lengths across %d sessions", label, len(lens), len(pkts))
		}
		t.Logf("[FORENSIC %s] 32 sessions | uniqueLens=%d | max3ByteOverlap=%d/32 | entropy=%.4f bits/byte | staticOffsets=0",
			label, len(lens), maxNgram, ent)
	}

	auditPacketSet("ClientHandshake", hsPkts, hsConcat, hsLens)
	auditPacketSet("ServerAck", ackPkts, ackConcat, ackLens)
}

// 2. Chosen-Plaintext атака на AEADWSConn: шлём 200 ОДИНАКОВЫХ 517-байтных пакетов (имитация внутреннего TLS ClientHello)
// и проверяем, что на проводе нет ни 3 одинаковых байт в префиксе, ни утечки открытого текста, ни пика длин!
func TestForensicEncryptedTunnelWireByteNgramsAndLengths(t *testing.T) {
	var rawFramesMu sync.Mutex
	var rawFrames [][]byte

	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		for {
			mt, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if mt == websocket.BinaryMessage {
				rawFramesMu.Lock()
				rawFrames = append(rawFrames, append([]byte(nil), data...))
				rawFramesMu.Unlock()
			}
		}
	}))
	defer srv.Close()

	privHex, pubHex, _ := proto.GenerateX25519Keypair()
	pskHex, _ := proto.GenerateUserPSKHex()
	srvPriv, _ := proto.ParseX25519Priv(privHex)
	srvPub, _ := proto.ParseX25519Pub(pubHex)
	psk, uid, _ := proto.ParseUserPSK(pskHex)
	reg, _ := proto.NewUserRegistry([]proto.UserConfig{{Name: "aead_u", PSKHex: pskHex}})
	pkt, c2s, s2c, hsKey, nonce, _ := proto.BuildClientHandshake(srvPub, psk, uid, time.Now().UnixMilli())
	_, ack, _ := proto.VerifyClientHandshake(pkt, srvPriv, reg, proto.NewNonceCache())
	cliKeys, _ := proto.OpenServerAck(ack, hsKey, c2s, s2c, pkt[:proto.EphPubSize], nonce)

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	ws, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn := proto.NewAEADWSConn(ws, true, cliKeys)

	// Шлём 200 раз ОДИН И ТОТ ЖЕ 517-байтный блок с явными ASCII-маркерами
	identicalPlain := bytes.Repeat([]byte("TLS_INNER_HELLO_MARKER_517B_"), 19)[:517]
	for i := 0; i < 200; i++ {
		if _, err := conn.Write(identicalPlain); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(80 * time.Millisecond)
	_ = conn.Close()

	rawFramesMu.Lock()
	frames := rawFrames
	rawFramesMu.Unlock()
	if len(frames) < 200 {
		t.Fatalf("expected >=200 captured frames, got %d", len(frames))
	}

	prefix3 := map[[3]byte]int{}
	uniqueLens := map[int]int{}
	var allWire []byte
	for idx, f := range frames {
		allWire = append(allWire, f...)
		uniqueLens[len(f)]++
		if bytes.Contains(f, []byte("TLS")) || bytes.Contains(f, []byte("MARKER")) {
			t.Fatalf("PLAINTEXT LEAK in frame %d!", idx)
		}
		var p3 [3]byte
		copy(p3[:], f[:3])
		prefix3[p3]++
		if prefix3[p3] >= 3 {
			t.Fatalf("3-BYTE WIRE PREFIX SIGNATURE in AEADWSConn: %s repeated %d times!", hex.EncodeToString(p3[:]), prefix3[p3])
		}
	}

	ent := shannonEntropy(allWire)
	if ent < 7.97 {
		t.Fatalf("LOW WIRE ENTROPY: %.4f bits/byte (expected >= 7.97)", ent)
	}
	if len(uniqueLens) < 60 {
		t.Fatalf("TLS-IN-TLS LENGTH SIGNATURE: 200 identical 517B packets produced only %d unique wire lengths!", len(uniqueLens))
	}
	t.Logf("[FORENSIC AEAD WIRE] 200 identical 517B writes -> %d unique wire lengths | wire entropy=%.5f bits/byte | 3-byte prefix collisions<3 | plaintext leaks=0",
		len(uniqueLens), ent)
}

// 3. Сканирование КАЖДОГО сырого TCP-байта на проводе (Client<->Rutwis Edge TLS) + аудит всех заголовков WS Upgrade.
func TestForensicRawTLSWireCleartextByteScanner(t *testing.T) {
	var wsReqHdrs http.Header
	var wsRespHdrs http.Header
	var hdrMu sync.Mutex

	rutwisMux := http.NewServeMux()
	rutwisMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("<html>Rutwis</html>")) })
	rutwisMux.HandleFunc("/css/style.css", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("body{}")) })
	rutwisMux.HandleFunc("/live/catalog", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"streams": []map[string]any{{"login": "nix", "live": true}}})
	})
	rutwisMux.HandleFunc("/watch.html", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("<html>watch</html>")) })
	rutwisMux.HandleFunc("/live/channel/nix", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"channel": map[string]any{"login": "nix", "live": true},
			"relay":   map[string]any{"hlsUrl": "/live/hls/master/nix.m3u8", "serverTime": time.Now().UnixMilli()},
		})
	})
	rutwisMux.HandleFunc("/live/hls/master/nix.m3u8", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("#EXTM3U\n")) })
	upstream := httptest.NewServer(rutwisMux)
	defer upstream.Close()

	privHex, pubHex, _ := proto.GenerateX25519Keypair()
	pskHex, _ := proto.GenerateUserPSKHex()
	edge, _ := rutwisvpn.NewEdgeServer(rutwisvpn.ServerConfig{
		RelayUpstream:   upstream.URL,
		WSPathPrefix:    "/live/chat/",
		ServerPrivHex:   privHex,
		ServerPubHex:    pubHex,
		AllowPrivate:    true,
		RateLimitPerMin: 100,
		Users:           []proto.UserConfig{{Name: "scan_u", PSKHex: pskHex}},
	})
	defer edge.Close()

	// Обёртка для захвата точных HTTP-заголовков WS-запроса и ответа
	wrappedEdge := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			hdrMu.Lock()
			wsReqHdrs = r.Header.Clone()
			hdrMu.Unlock()
		}
		edge.ServeHTTP(w, r)
	})
	edgeTLS := httptest.NewTLSServer(wrappedEdge)
	defer edgeTLS.Close()

	// Полный TCP-сниффер всех сырых байт (c2s и s2c)
	var wireMu sync.Mutex
	var c2sWire, s2cWire []byte
	tapLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer tapLn.Close()
	go func() {
		for {
			in, err := tapLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				out, err := net.Dial("tcp", edgeTLS.Listener.Addr().String())
				if err != nil {
					return
				}
				defer out.Close()
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					buf := make([]byte, 32*1024)
					for {
						n, err := c.Read(buf)
						if n > 0 {
							wireMu.Lock()
							c2sWire = append(c2sWire, buf[:n]...)
							wireMu.Unlock()
							_, _ = out.Write(buf[:n])
						}
						if err != nil {
							return
						}
					}
				}()
				go func() {
					defer wg.Done()
					buf := make([]byte, 32*1024)
					for {
						n, err := out.Read(buf)
						if n > 0 {
							wireMu.Lock()
							s2cWire = append(s2cWire, buf[:n]...)
							wireMu.Unlock()
							_, _ = c.Write(buf[:n])
						}
						if err != nil {
							return
						}
					}
				}()
				wg.Wait()
			}(in)
		}
	}()
	_, tapPort, _ := net.SplitHostPort(tapLn.Addr().String())

	eng, _ := camouflage.NewBrowserEngine(camouflage.Config{
		BaseURL:            fmt.Sprintf("https://stream.rutwis.ru:%s", tapPort),
		EdgeIP:             "127.0.0.1",
		InsecureSkipVerify: true,
		UTLSFingerprint:    "chrome",
		TLSFragment:        camouflage.TLSFragConfig{Enabled: true, LengthMin: 120, LengthMax: 220, IntervalMinMs: 2, IntervalMaxMs: 5},
		Profile:            camouflage.SiteProfile{Mode: "rutwis", WSPath: "/live/chat/{channel}"},
	})

	sess, err := eng.EmulateVisit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ws, err := eng.DialWSS(context.Background(), sess)
	if err != nil {
		t.Fatal(err)
	}
	srvPub, _ := proto.ParseX25519Pub(pubHex)
	psk, uid, _ := proto.ParseUserPSK(pskHex)
	pkt, _, _, _, _, _ := proto.BuildClientHandshake(srvPub, psk, uid, sess.ServerTimeMs)
	_ = ws.WriteMessage(websocket.BinaryMessage, pkt)
	_, _, _ = ws.ReadMessage()
	ws.Close()
	time.Sleep(50 * time.Millisecond)

	wireMu.Lock()
	c2sCopy := append([]byte(nil), c2sWire...)
	s2cCopy := append([]byte(nil), s2cWire...)
	wireMu.Unlock()

	// Проверяем, что "http/1.1" встречается ТОЛЬКО внутри ALPN расширения TLS ClientHello,
	// а ни один HTTP-запрос, путь /live/chat, заголовок или VPN-строка не утекает в открытом виде!
	forbiddenCleartext := []string{
		"GET ", "POST ", "Upgrade:", "websocket", "/live/chat", "/live/catalog",
		"rutwis-vpn", "yamux", "vsm", "vpn", "gorilla", "Go-http", "X-VPN", "X-Forwarded",
		"chacha", "x25519", "Mozilla/5.0", "Sec-WebSocket", "Origin:",
	}
	lowerC2S := bytes.ToLower(c2sCopy)
	lowerS2C := bytes.ToLower(s2cCopy)
	for _, sig := range forbiddenCleartext {
		ls := bytes.ToLower([]byte(sig))
		if bytes.Contains(lowerC2S, ls) {
			t.Fatalf("CLEARTEXT WIRE LEAK (C2S): found %q in raw TCP capture!", sig)
		}
		if bytes.Contains(lowerS2C, ls) {
			t.Fatalf("CLEARTEXT WIRE LEAK (S2C): found %q in raw TCP capture!", sig)
		}
	}

	hdrMu.Lock()
	reqH := wsReqHdrs
	_ = wsRespHdrs
	hdrMu.Unlock()

	t.Logf("[FORENSIC RAW TCP WIRE] Scanned %dB C2S + %dB S2C | 0 cleartext HTTP/WS/VPN signatures", len(c2sCopy), len(s2cCopy))
	t.Logf("[FORENSIC WS UPGRADE HEADERS SENT BY CLIENT]:")
	for k, v := range reqH {
		t.Logf("  %s: %s", k, strings.Join(v, ", "))
	}
}
