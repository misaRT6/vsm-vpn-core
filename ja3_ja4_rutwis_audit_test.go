package vpn_test

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"

	"rutwis-vpn/pkg/camouflage"
	"rutwis-vpn/pkg/proto"
	"rutwis-vpn/pkg/rutwisvpn"
)

type parsedClientHello struct {
	LegacyVersion uint16
	MaxVersion    uint16
	Ciphers       []uint16
	Extensions    []uint16
	Curves        []uint16
	PointFormats  []uint8
	SigAlgs       []uint16
	ALPNs         []string
	SNI           string
	HasGREASE     bool
	RawBytesLen   int
}

func isGREASE(v uint16) bool {
	return (v & 0x0f0f) == 0x0a0a
}

func parseTLSClientHello(raw []byte) (*parsedClientHello, error) {
	if len(raw) < 5 || raw[0] != 0x16 {
		return nil, fmt.Errorf("not a TLS handshake record (first byte=0x%02x, len=%d)", raw[0], len(raw))
	}
	// Собираем payload из одного или нескольких TLS Handshake records (на случай фрагментации на уровне TLS)
	var hs []byte
	pos := 0
	for pos+5 <= len(raw) && raw[pos] == 0x16 {
		recLen := int(binary.BigEndian.Uint16(raw[pos+3 : pos+5]))
		if pos+5+recLen > len(raw) {
			break
		}
		hs = append(hs, raw[pos+5:pos+5+recLen]...)
		pos += 5 + recLen
		if len(hs) >= 4 {
			hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if len(hs) >= 4+hsLen {
				break
			}
		}
	}
	if len(hs) < 42 || hs[0] != 0x01 {
		return nil, fmt.Errorf("not a ClientHello handshake (type=0x%02x, len=%d)", hs[0], len(hs))
	}

	out := &parsedClientHello{RawBytesLen: len(raw)}
	p := 4
	out.LegacyVersion = binary.BigEndian.Uint16(hs[p : p+2])
	out.MaxVersion = out.LegacyVersion
	p += 2 + 32 // version + random

	if p >= len(hs) {
		return nil, fmt.Errorf("truncated session id")
	}
	sidLen := int(hs[p])
	p += 1 + sidLen

	if p+2 > len(hs) {
		return nil, fmt.Errorf("truncated cipher suites")
	}
	csLen := int(binary.BigEndian.Uint16(hs[p : p+2]))
	p += 2
	for i := 0; i+1 < csLen && p+2 <= len(hs); i += 2 {
		c := binary.BigEndian.Uint16(hs[p : p+2])
		p += 2
		if isGREASE(c) {
			out.HasGREASE = true
			continue
		}
		out.Ciphers = append(out.Ciphers, c)
	}

	if p >= len(hs) {
		return nil, fmt.Errorf("truncated compression")
	}
	compLen := int(hs[p])
	p += 1 + compLen

	if p+2 > len(hs) {
		return out, nil
	}
	extTotalLen := int(binary.BigEndian.Uint16(hs[p : p+2]))
	p += 2
	end := p + extTotalLen
	if end > len(hs) {
		end = len(hs)
	}

	for p+4 <= end {
		extType := binary.BigEndian.Uint16(hs[p : p+2])
		extLen := int(binary.BigEndian.Uint16(hs[p+2 : p+4]))
		p += 4
		if p+extLen > end {
			break
		}
		extData := hs[p : p+extLen]
		p += extLen

		if isGREASE(extType) {
			out.HasGREASE = true
			continue
		}
		out.Extensions = append(out.Extensions, extType)

		switch extType {
		case 0x0000: // SNI
			if len(extData) >= 5 {
				nameLen := int(binary.BigEndian.Uint16(extData[3:5]))
				if 5+nameLen <= len(extData) {
					out.SNI = string(extData[5 : 5+nameLen])
				}
			}
		case 0x000a: // supported_groups
			if len(extData) >= 2 {
				l := int(binary.BigEndian.Uint16(extData[0:2]))
				for i := 2; i+1 < 2+l && i+1 < len(extData); i += 2 {
					g := binary.BigEndian.Uint16(extData[i : i+2])
					if isGREASE(g) {
						out.HasGREASE = true
						continue
					}
					out.Curves = append(out.Curves, g)
				}
			}
		case 0x000b: // ec_point_formats
			if len(extData) >= 1 {
				l := int(extData[0])
				for i := 1; i < 1+l && i < len(extData); i++ {
					out.PointFormats = append(out.PointFormats, extData[i])
				}
			}
		case 0x000d: // signature_algorithms
			if len(extData) >= 2 {
				l := int(binary.BigEndian.Uint16(extData[0:2]))
				for i := 2; i+1 < 2+l && i+1 < len(extData); i += 2 {
					out.SigAlgs = append(out.SigAlgs, binary.BigEndian.Uint16(extData[i:i+2]))
				}
			}
		case 0x0010: // ALPN
			if len(extData) >= 2 {
				l := int(binary.BigEndian.Uint16(extData[0:2]))
				ap := 2
				for ap < 2+l && ap < len(extData) {
					pl := int(extData[ap])
					ap++
					if ap+pl <= len(extData) {
						out.ALPNs = append(out.ALPNs, string(extData[ap:ap+pl]))
					}
					ap += pl
				}
			}
		case 0x002b: // supported_versions
			if len(extData) >= 1 {
				l := int(extData[0])
				for i := 1; i+1 < 1+l && i+1 < len(extData); i += 2 {
					v := binary.BigEndian.Uint16(extData[i : i+2])
					if isGREASE(v) {
						out.HasGREASE = true
						continue
					}
					if v > out.MaxVersion {
						out.MaxVersion = v
					}
				}
			}
		}
	}
	return out, nil
}

func (ch *parsedClientHello) JA3() (raw string, hash string) {
	joinU16 := func(a []uint16) string {
		s := make([]string, len(a))
		for i, v := range a {
			s[i] = strconv.Itoa(int(v))
		}
		return strings.Join(s, "-")
	}
	pf := make([]string, len(ch.PointFormats))
	for i, v := range ch.PointFormats {
		pf[i] = strconv.Itoa(int(v))
	}
	raw = fmt.Sprintf("%d,%s,%s,%s,%s", ch.LegacyVersion, joinU16(ch.Ciphers), joinU16(ch.Extensions), joinU16(ch.Curves), strings.Join(pf, "-"))
	sum := md5.Sum([]byte(raw))
	return raw, hex.EncodeToString(sum[:])
}

func (ch *parsedClientHello) JA4() string {
	ver := "12"
	if ch.MaxVersion == 0x0304 {
		ver = "13"
	} else if ch.MaxVersion == 0x0302 {
		ver = "11"
	}
	sniFlag := "i"
	if ch.SNI != "" && net.ParseIP(ch.SNI) == nil {
		sniFlag = "d"
	}
	cCnt := len(ch.Ciphers)
	if cCnt > 99 {
		cCnt = 99
	}
	eCnt := len(ch.Extensions)
	if eCnt > 99 {
		eCnt = 99
	}
	alpn2 := "00"
	if len(ch.ALPNs) > 0 && len(ch.ALPNs[0]) > 0 {
		a := ch.ALPNs[0]
		if a == "http/1.1" {
			alpn2 = "h1"
		} else {
			alpn2 = string([]byte{a[0], a[len(a)-1]})
		}
	}
	prefix := fmt.Sprintf("t%s%s%02d%02d%s", ver, sniFlag, cCnt, eCnt, alpn2)

	cHex := make([]string, len(ch.Ciphers))
	for i, c := range ch.Ciphers {
		cHex[i] = fmt.Sprintf("%04x", c)
	}
	sort.Strings(cHex)
	cSum := sha256.Sum256([]byte(strings.Join(cHex, ",")))
	cHash := hex.EncodeToString(cSum[:])[:12]

	var eHex []string
	for _, e := range ch.Extensions {
		if e == 0x0000 || e == 0x0010 { // FoxIO JA4 spec excludes SNI & ALPN from extension hash
			continue
		}
		eHex = append(eHex, fmt.Sprintf("%04x", e))
	}
	sort.Strings(eHex)
	var sigHex []string
	for _, s := range ch.SigAlgs {
		sigHex = append(sigHex, fmt.Sprintf("%04x", s))
	}
	eInput := strings.Join(eHex, ",")
	if len(sigHex) > 0 {
		eInput += "_" + strings.Join(sigHex, ",")
	}
	eSum := sha256.Sum256([]byte(eInput))
	eHash := hex.EncodeToString(eSum[:])[:12]

	return fmt.Sprintf("%s_%s_%s", prefix, cHash, eHash)
}

func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var freq [256]int
	for _, b := range data {
		freq[b]++
	}
	var ent float64
	n := float64(len(data))
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func TestRutwisJA3JA4AndSignatureAudit(t *testing.T) {
	// 1. Сначала снимаем эталонный JA3/JA4 стандартного Go crypto/tls, чтобы доказать, что наш VSM на него НЕ похож!
	var stdlibCH *parsedClientHello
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
		stdlibCH, _ = parseTLSClientHello(buf[:n])
	}()
	_, _ = tls.Dial("tcp", stdLn.Addr().String(), &tls.Config{ServerName: "stream.rutwis.ru", InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}})
	if stdlibCH == nil {
		t.Fatal("failed to capture Go stdlib ClientHello")
	}
	_, stdJA3 := stdlibCH.JA3()
	stdJA4 := stdlibCH.JA4()

	// 2. Поднимаем мок Rutwis upstream + реальный EdgeServer поверх TLS + TCP-сниффер на проводе
	var hdrMu sync.Mutex
	var leakedHeaders []string
	var visitedPaths []string
	forbiddenSubstrings := []string{"go-http", "gorilla", "x-vpn", "x-proxy", "x-forwarded", "rutwis-vpn", "yamux"}

	checkHeaders := func(r *http.Request) {
		hdrMu.Lock()
		defer hdrMu.Unlock()
		visitedPaths = append(visitedPaths, r.URL.Path)
		for k, vals := range r.Header {
			lk := strings.ToLower(k)
			lv := strings.ToLower(strings.Join(vals, ","))
			for _, bad := range forbiddenSubstrings {
				if strings.Contains(lk, bad) || strings.Contains(lv, bad) {
					leakedHeaders = append(leakedHeaders, fmt.Sprintf("%s: %s (on %s)", k, lv, r.URL.Path))
				}
			}
		}
	}

	var upgrader = websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	rutwisMux := http.NewServeMux()
	rutwisMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		checkHeaders(r)
		_, _ = w.Write([]byte("<html><head><title>Rutwis Live</title></head><body>Rutwis</body></html>"))
	})
	rutwisMux.HandleFunc("/css/style.css", func(w http.ResponseWriter, r *http.Request) { checkHeaders(r); _, _ = w.Write([]byte("body{}")) })
	rutwisMux.HandleFunc("/live/catalog", func(w http.ResponseWriter, r *http.Request) {
		checkHeaders(r)
		_ = json.NewEncoder(w).Encode(map[string]any{"streams": []map[string]any{{"login": "nix", "live": true}}})
	})
	rutwisMux.HandleFunc("/watch.html", func(w http.ResponseWriter, r *http.Request) { checkHeaders(r); _, _ = w.Write([]byte("<html>watch</html>")) })
	rutwisMux.HandleFunc("/account/me", func(w http.ResponseWriter, r *http.Request) { checkHeaders(r); _, _ = w.Write([]byte(`{"guest":true}`)) })
	rutwisMux.HandleFunc("/live/emotes/", func(w http.ResponseWriter, r *http.Request) { checkHeaders(r); _, _ = w.Write([]byte(`[]`)) })
	rutwisMux.HandleFunc("/media/thumb/", func(w http.ResponseWriter, r *http.Request) { checkHeaders(r); _, _ = w.Write([]byte("JFIF")) })
	rutwisMux.HandleFunc("/live/channel/nix", func(w http.ResponseWriter, r *http.Request) {
		checkHeaders(r)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"channel": map[string]any{"login": "nix", "live": true},
			"relay":   map[string]any{"hlsUrl": "/live/hls/master/nix.m3u8", "serverTime": time.Now().UnixMilli()},
		})
	})
	rutwisMux.HandleFunc("/live/hls/master/nix.m3u8", func(w http.ResponseWriter, r *http.Request) {
		checkHeaders(r)
		_, _ = w.Write([]byte("#EXTM3U\n/live/hls/variant/nix/720p.m3u8\n"))
	})
	rutwisMux.HandleFunc("/live/hls/variant/nix/720p.m3u8", func(w http.ResponseWriter, r *http.Request) {
		checkHeaders(r)
		_, _ = w.Write([]byte("#EXTM3U\n/live/hls/stream/nix/seg001.ts\n"))
	})
	rutwisMux.HandleFunc("/live/hls/stream/", func(w http.ResponseWriter, r *http.Request) { checkHeaders(r); _, _ = w.Write([]byte("TS")) })
	rutwisMux.HandleFunc("/live/chat/", func(w http.ResponseWriter, r *http.Request) {
		checkHeaders(r)
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		mt, msg, err := ws.ReadMessage()
		if err == nil {
			_ = ws.WriteMessage(mt, append([]byte("CHAT_ECHO:"), msg...))
		}
	})
	rutwisUpstream := httptest.NewServer(rutwisMux)
	defer rutwisUpstream.Close()

	privHex, pubHex, _ := proto.GenerateX25519Keypair()
	pskHex, _ := proto.GenerateUserPSKHex()
	edge, err := rutwisvpn.NewEdgeServer(rutwisvpn.ServerConfig{
		RelayUpstream:   rutwisUpstream.URL,
		WSPathPrefix:    "/live/chat/",
		ServerPrivHex:   privHex,
		ServerPubHex:    pubHex,
		AllowPrivate:    true,
		RateLimitPerMin: 60,
		Users:           []proto.UserConfig{{Name: "rutwis_user", PSKHex: pskHex}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer edge.Close()

	edgeTLS := httptest.NewTLSServer(edge)
	defer edgeTLS.Close()
	_, edgePort, _ := net.SplitHostPort(edgeTLS.Listener.Addr().String())

	// 3. Wire-перехватчик TCP между VSM-клиентом и Rutwis Edge TLS (снимаем сырые ClientHello и считаем фрагменты!)
	var capMu sync.Mutex
	var capturedHellos []*parsedClientHello
	var fragCounts []int

	tapLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tapLn.Close()

	go func() {
		for {
			c, err := tapLn.Accept()
			if err != nil {
				return
			}
			go func(in net.Conn) {
				defer in.Close()
				out, err := net.Dial("tcp", edgeTLS.Listener.Addr().String())
				if err != nil {
					return
				}
				defer out.Close()

				// Перехватываем первые TCP-чтения (ClientHello может прийти в 3-5 фрагментах)
				var chBuf []byte
				reads := 0
				for {
					_ = in.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
					tmp := make([]byte, 4096)
					n, rerr := in.Read(tmp)
					if n > 0 {
						reads++
						chBuf = append(chBuf, tmp[:n]...)
						_, _ = out.Write(tmp[:n])
						if len(chBuf) >= 5 && chBuf[0] == 0x16 {
							recLen := int(binary.BigEndian.Uint16(chBuf[3:5]))
							if len(chBuf) >= 5+recLen {
								break
							}
						}
					}
					if rerr != nil {
						break
					}
				}
				_ = in.SetReadDeadline(time.Time{})
				if parsed, err := parseTLSClientHello(chBuf); err == nil {
					capMu.Lock()
					capturedHellos = append(capturedHellos, parsed)
					fragCounts = append(fragCounts, reads)
					capMu.Unlock()
				}
				go io.Copy(in, out)
				_, _ = io.Copy(out, in)
			}(c)
		}
	}()
	_, tapPort, _ := net.SplitHostPort(tapLn.Addr().String())

	// 4. Запускаем VSM-клиент именно под конфиг Rutwis (Chrome uTLS + SNI Frag + Rutwis EmulateVisit)
	eng, err := camouflage.NewBrowserEngine(camouflage.Config{
		BaseURL:            fmt.Sprintf("https://stream.rutwis.ru:%s", tapPort),
		EdgeIP:             "127.0.0.1",
		InsecureSkipVerify: true,
		UTLSFingerprint:    "chrome",
		TLSFragment: camouflage.TLSFragConfig{
			Enabled:       true,
			LengthMin:     120,
			LengthMax:     220,
			IntervalMinMs: 2,
			IntervalMaxMs: 6,
		},
		Profile: camouflage.SiteProfile{
			Mode:   "rutwis",
			WSPath: "/live/chat/{channel}",
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	sess, err := eng.EmulateVisit(context.Background())
	if err != nil {
		t.Fatalf("Rutwis EmulateVisit failed: %v", err)
	}
	if sess.Channel != "nix" {
		t.Fatalf("expected live channel nix, got %q", sess.Channel)
	}

	ws, err := eng.DialWSS(context.Background(), sess)
	if err != nil {
		t.Fatalf("Rutwis DialWSS failed: %v", err)
	}
	defer ws.Close()

	// Проверяем 2 handshake-пакета на отсутствие статики и высокую энтропию
	srvPub, _ := proto.ParseX25519Pub(pubHex)
	psk, uid, _ := proto.ParseUserPSK(pskHex)
	pkt1, c2s, s2c, hsKey, nonce, _ := proto.BuildClientHandshake(srvPub, psk, uid, sess.ServerTimeMs)
	pkt2, _, _, _, _, _ := proto.BuildClientHandshake(srvPub, psk, uid, sess.ServerTimeMs)
	if string(pkt1[:40]) == string(pkt2[:40]) {
		t.Fatal("SIGNATURE LEAK: handshake prefix/userTag is static across sessions!")
	}
	hsEnt := shannonEntropy(pkt1)
	if hsEnt < 5.2 {
		t.Fatalf("LOW ENTROPY handshake packet: %.2f bits/byte", hsEnt)
	}

	if err := ws.WriteMessage(websocket.BinaryMessage, pkt1); err != nil {
		t.Fatal(err)
	}
	_, ack, err := ws.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	cliKeys, err := proto.OpenServerAck(ack, hsKey, c2s, s2c, pkt1[:proto.EphPubSize], nonce)
	if err != nil {
		t.Fatalf("OpenServerAck failed: %v", err)
	}

	// Проверяем рабочий туннель Yamux
	aead := proto.NewAEADWSConn(ws, true, cliKeys)
	ym, err := yamux.Client(aead, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ym.Close()

	// 5. Проверяем Active-Probing Resistance на Edge-сервере
	// 5a. Обычный текстовый чат на /live/chat/nix должен проксироваться в Rutwis
	chatDialer := websocket.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	chatURL := fmt.Sprintf("wss://127.0.0.1:%s/live/chat/nix", edgePort)
	chatHdr := http.Header{"Origin": []string{fmt.Sprintf("https://127.0.0.1:%s", edgePort)}}
	chatWS, _, err := chatDialer.Dial(chatURL, chatHdr)
	if err != nil {
		t.Fatalf("legit chat WS failed: %v", err)
	}
	_ = chatWS.WriteMessage(websocket.TextMessage, []byte("hello rutwis"))
	_, chatReply, err := chatWS.ReadMessage()
	chatWS.Close()
	if err != nil || string(chatReply) != "CHAT_ECHO:hello rutwis" {
		t.Fatalf("chat passthrough broken: %q err=%v", string(chatReply), err)
	}

	// 5b. Cross-Origin WS-проба должна отбиваться (403)
	_, badOrigResp, err := chatDialer.Dial(chatURL, http.Header{"Origin": []string{"https://evil-prober.example"}})
	if err == nil || badOrigResp == nil || badOrigResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin WS probe, got err=%v resp=%v", err, badOrigResp)
	}

	// 5c. Битый бинарный зонд должен закрываться с anti-probe jitter (>=30ms)
	probeWS, _, err := chatDialer.Dial(chatURL, chatHdr)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	_ = probeWS.WriteMessage(websocket.BinaryMessage, make([]byte, 128))
	_, _, perr := probeWS.ReadMessage()
	probeDur := time.Since(t0)
	probeWS.Close()
	if perr == nil {
		t.Fatal("expected binary probe to be rejected")
	}
	if probeDur < 25*time.Millisecond {
		t.Fatalf("TIMING ORACLE: binary probe closed too fast (%v), expected >=30ms jitter", probeDur)
	}

	// 6. Итоговая проверка JA3 / JA4 и заголовков
	hdrMu.Lock()
	if len(leakedHeaders) > 0 {
		t.Fatalf("SIGNATURE LEAK in HTTP/WS headers: %v", leakedHeaders)
	}
	hdrMu.Unlock()

	capMu.Lock()
	defer capMu.Unlock()
	if len(capturedHellos) < 2 {
		t.Fatalf("expected at least 2 TLS ClientHellos (HTTPS + WSS), got %d", len(capturedHellos))
	}

	httpsCH := capturedHellos[0]
	wssCH := capturedHellos[len(capturedHellos)-1]
	_, httpsJA3 := httpsCH.JA3()
	httpsJA4 := httpsCH.JA4()
	_, wssJA3 := wssCH.JA3()
	wssJA4 := wssCH.JA4()

	if httpsJA3 == stdJA3 || httpsJA4 == stdJA4 {
		t.Fatalf("FINGERPRINT LEAK: HTTPS ClientHello matches Go stdlib! JA3=%s JA4=%s", httpsJA3, httpsJA4)
	}
	if !httpsCH.HasGREASE || !wssCH.HasGREASE {
		t.Fatal("FINGERPRINT LEAK: Chrome GREASE values missing from ClientHello!")
	}
	if httpsCH.SNI != "stream.rutwis.ru" || wssCH.SNI != "stream.rutwis.ru" {
		t.Fatalf("unexpected SNI: https=%q wss=%q", httpsCH.SNI, wssCH.SNI)
	}
	if len(httpsCH.ALPNs) == 0 || httpsCH.ALPNs[0] != "h2" {
		t.Fatalf("expected HTTPS ALPN h2, got %v", httpsCH.ALPNs)
	}
	if len(wssCH.ALPNs) == 0 || wssCH.ALPNs[0] != "http/1.1" {
		t.Fatalf("expected WSS ALPN http/1.1, got %v", wssCH.ALPNs)
	}

	t.Logf("=== RUTWIS VSM JA3 / JA4 & SIGNATURE AUDIT REPORT ===")
	t.Logf("Go stdlib baseline : JA3=%s | JA4=%s | GREASE=%v", stdJA3, stdJA4, stdlibCH.HasGREASE)
	t.Logf("VSM HTTPS (Chrome) : JA3=%s | JA4=%s | GREASE=%v | ALPN=%v | SNI=%s | TCP-Frags=%d", httpsJA3, httpsJA4, httpsCH.HasGREASE, httpsCH.ALPNs, httpsCH.SNI, fragCounts[0])
	t.Logf("VSM WSS   (Chrome) : JA3=%s | JA4=%s | GREASE=%v | ALPN=%v | SNI=%s | TCP-Frags=%d", wssJA3, wssJA4, wssCH.HasGREASE, wssCH.ALPNs, wssCH.SNI, fragCounts[len(fragCounts)-1])
	t.Logf("Handshake Entropy  : %.2f bits/byte (len1=%d, len2=%d) | Active-Probe Jitter=%v | Leaked Headers=0", hsEnt, len(pkt1), len(pkt2), probeDur)
}
