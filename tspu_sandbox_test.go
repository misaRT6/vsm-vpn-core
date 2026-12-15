package vpn_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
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

type wireEvent struct {
	ConnID int
	Dir    string // "C->S" or "S->C"
	Data   []byte
	At     time.Time
}

type tspuSniffer struct {
	mu     sync.Mutex
	nextID int
	events []wireEvent
	conns  map[int][][]byte // connID -> list of client Write chunks
}

func newTspuSniffer() *tspuSniffer {
	return &tspuSniffer{
		conns: make(map[int][][]byte),
	}
}

func (s *tspuSniffer) wrap(c net.Conn) net.Conn {
	s.mu.Lock()
	s.nextID++
	id := s.nextID
	s.mu.Unlock()
	return &tappedConn{Conn: c, id: id, sniffer: s}
}

type tappedConn struct {
	net.Conn
	id      int
	sniffer *tspuSniffer
}

func (t *tappedConn) Write(p []byte) (int, error) {
	n, err := t.Conn.Write(p)
	if n > 0 {
		cp := make([]byte, n)
		copy(cp, p[:n])
		t.sniffer.mu.Lock()
		t.sniffer.conns[t.id] = append(t.sniffer.conns[t.id], cp)
		t.sniffer.events = append(t.sniffer.events, wireEvent{ConnID: t.id, Dir: "C->S", Data: cp, At: time.Now()})
		t.sniffer.mu.Unlock()
	}
	return n, err
}

// extractTLSRecordLengths разбирает сырые TLS-записи (0x17 0x03 0x03 <len>) из потока C->S.
func extractTLSRecordLengths(chunks [][]byte) []int {
	var stream []byte
	for _, c := range chunks {
		stream = append(stream, c...)
	}
	var appLens []int
	off := 0
	for off+5 <= len(stream) {
		recType := stream[off]
		verMaj := stream[off+1]
		recLen := int(binary.BigEndian.Uint16(stream[off+3 : off+5]))
		if verMaj != 0x03 || recLen <= 0 || off+5+recLen > len(stream) {
			break
		}
		if recType == 0x17 { // Application Data
			appLens = append(appLens, recLen)
		}
		off += 5 + recLen
	}
	return appLens
}

func TestTSPUSandboxWireFilterAndBenchmark(t *testing.T) {
	privHex, pubHex, err := proto.GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	pskHex, err := proto.GenerateUserPSKHex()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Внутренний mock Rutwis relay (upstream за rutwis-edge)
	var chatUpgrader = websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	relayMux := http.NewServeMux()
	relayMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("<html>Rutwis</html>")) })
	relayMux.HandleFunc("/css/style.css", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("body{}")) })
	relayMux.HandleFunc("/account/me", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"user":null}`)) })
	relayMux.HandleFunc("/live/emotes/nix", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"emotes":{}}`)) })
	relayMux.HandleFunc("/live/catalog", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"streams": []map[string]any{{"login": "nix", "live": true}},
		})
	})
	relayMux.HandleFunc("/watch.html", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("<html>watch</html>")) })
	relayMux.HandleFunc("/media/thumb/nix.jpg", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("JPEGDATA")) })
	relayMux.HandleFunc("/live/channel/nix", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"channel": map[string]any{"login": "nix", "live": true},
			"relay":   map[string]any{"hlsUrl": "/live/hls/master/nix.m3u8", "serverTime": time.Now().UnixMilli()},
		})
	})
	relayMux.HandleFunc("/live/hls/master/nix.m3u8", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("#EXTM3U\n/live/hls/variant/nix/aaaa/bbbb.m3u8\n"))
	})
	relayMux.HandleFunc("/live/hls/variant/nix/aaaa/bbbb.m3u8", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("#EXTM3U\n/live/hls/stream/nix/chunk-1-2.ts\n"))
	})
	relayMux.HandleFunc("/live/chat/", func(w http.ResponseWriter, r *http.Request) {
		ws, err := chatUpgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		for {
			mt, msg, err := ws.ReadMessage()
			if err != nil {
				return
			}
			_ = ws.WriteMessage(mt, msg)
		}
	})
	relaySrv := httptest.NewServer(relayMux)
	defer relaySrv.Close()

	// 2. Тест SSRF-блокировки (allowPrivate: false) и Edge-сервер (allowPrivate: true для эхо-бенчмарка)
	restrictedHandler, err := rutwisvpn.NewEdgeHandler(rutwisvpn.ServerConfig{
		RelayUpstream: relaySrv.URL,
		ServerPrivHex: privHex,
		AllowPrivate:  false,
		Users:         []proto.UserConfig{{Name: "sandbox", PSKHex: pskHex}},
	})
	if err != nil {
		t.Fatal(err)
	}
	restrictedTLS := httptest.NewTLSServer(restrictedHandler)
	defer restrictedTLS.Close()

	// Разбираем хост и домен (ставим SNI-алиас чтобы проверить разрезку SNI, если localhost, хотя в TLS ClientHello тоже есть "localhost"!)
	edgeHandler, err := rutwisvpn.NewEdgeHandler(rutwisvpn.ServerConfig{
		RelayUpstream: relaySrv.URL,
		ServerPrivHex: privHex,
		AllowPrivate:  true,
		Users:         []proto.UserConfig{{Name: "sandbox", PSKHex: pskHex}},
	})
	if err != nil {
		t.Fatal(err)
	}
	edgeTLS := httptest.NewTLSServer(edgeHandler)
	defer edgeTLS.Close()

	// Внутренние целевые серверы (TLS-in-TLS цель + 2MB throughput эхо)
	innerTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("INNER_TLS_OK"))
	}))
	defer innerTLS.Close()

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 3. Проверка SSRF-защиты при allowPrivate=false (попытка пробить 127.0.0.1 должна быть заблокирована сервером!)
	ssrfClient, err := rutwisvpn.NewClient(rutwisvpn.ClientConfig{
		PoolSize:     1,
		ServerPubHex: pubHex,
		UserPSKHex:   pskHex,
		Camouflage: camouflage.Config{
			BaseURL:            restrictedTLS.URL,
			InsecureSkipVerify: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ssrfCtx, ssrfCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer ssrfCancel()
	if err := ssrfClient.Start(ssrfCtx); err != nil {
		t.Fatal(err)
	}
	badConn, err := ssrfClient.DialContext(ssrfCtx, "tcp", echoLn.Addr().String())
	if err == nil {
		var tmp [16]byte
		_, rErr := badConn.Read(tmp[:])
		_ = badConn.Close()
		if rErr == nil {
			t.Fatal("SSRF check failed: server with allowPrivate=false allowed connection to 127.0.0.1")
		}
	}
	_ = ssrfClient.Close()

	// 4. Запускаем песочницу со сниффером ТСПУ (используем SNI "stream.rutwis.test" через edgeIp "127.0.0.1"!)
	sniffer := newTspuSniffer()
	edgePort := strings.Split(strings.TrimPrefix(edgeTLS.URL, "https://"), ":")[1]
	client, err := rutwisvpn.NewClient(rutwisvpn.ClientConfig{
		PoolSize:     3,
		ServerPubHex: pubHex,
		UserPSKHex:   pskHex,
		Camouflage: camouflage.Config{
			BaseURL:             "https://stream.rutwis.test:" + edgePort,
			EdgeIP:              "127.0.0.1",
			HandshakeTimeoutSec: 45,
			InsecureSkipVerify:  true,
			TLSFragment: camouflage.TLSFragConfig{
				Enabled:       true,
				IntervalMinMs: 2,
				IntervalMaxMs: 5,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	client.SetRawDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		raw, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return sniffer.wrap(raw), nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	// 5. Имитация реального обмена:
	// (а) TLS-in-TLS запрос через туннель
	innerAddr := strings.TrimPrefix(innerTLS.URL, "https://")
	innerHttp := &http.Client{
		Transport: &http.Transport{
			DialContext: client.DialContext,
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
			},
		},
		Timeout: 10 * time.Second,
	}
	for i := 0; i < 3; i++ {
		resp, err := innerHttp.Get("https://" + innerAddr + "/")
		if err != nil {
			t.Fatalf("TLS-in-TLS request %d failed: %v", i, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(b) != "INNER_TLS_OK" {
			t.Fatalf("unexpected inner body: %q", string(b))
		}
	}

	// (б) Прогон 2 МБ данных для проверки скорости и распределения длин фреймов
	const benchSize = 2 * 1024 * 1024
	streamConn, err := client.DialContext(ctx, "tcp", echoLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	sendData := bytes.Repeat([]byte("RUTWIS_THROUGHPUT_PAYLOAD_0123456789_"), benchSize/37+1)[:benchSize]
	tStart := time.Now()
	errCh := make(chan error, 1)
	go func() {
		_, e := streamConn.Write(sendData)
		errCh <- e
	}()
	recvData := make([]byte, benchSize)
	if _, err := io.ReadFull(streamConn, recvData); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(tStart)
	_ = streamConn.Close()
	if !bytes.Equal(sendData, recvData) {
		t.Fatal("2MB echo mismatch")
	}
	mbps := (float64(benchSize*2) / (1024 * 1024)) / elapsed.Seconds()

	// (в) Тест пинга на 10 мелких пакетах
	pingConn, err := client.DialContext(ctx, "tcp", echoLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var totalPing time.Duration
	pingPayload := []byte("PING_64_BYTES_TEST_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456")
	pingResp := make([]byte, len(pingPayload))
	for i := 0; i < 10; i++ {
		t0 := time.Now()
		if _, err := pingConn.Write(pingPayload); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(pingConn, pingResp); err != nil {
			t.Fatal(err)
		}
		totalPing += time.Since(t0)
	}
	_ = pingConn.Close()

	// 6. ТСПУ-АНАЛИЗАТОР: фильтруем весь перехваченный проводной трафик
	sniffer.mu.Lock()
	connsSnapshot := make(map[int][][]byte, len(sniffer.conns))
	for k, v := range sniffer.conns {
		connsSnapshot[k] = append([][]byte(nil), v...)
	}
	sniffer.mu.Unlock()

	if len(connsSnapshot) < 4 {
		t.Fatalf("expected >=4 connections (browser+pool), got %d", len(connsSnapshot))
	}

	var totalAppRecords int
	lenHistogram := make(map[int]int)
	sniLeaks := 0
	tinyStormConns := 0

	for cid, chunks := range connsSnapshot {
		if len(chunks) == 0 {
			continue
		}
		// Проверка SNI DPI: полный "stream.rutwis.test" не должен лежать целиком в одном первом TCP-чанке
		// (и первые фрагменты не должны быть штормом >15 микропакетов <24B)
		tinyCount := 0
		for i, ch := range chunks {
			if i < 20 && bytes.Contains(ch, []byte("stream.rutwis.test")) {
				sniLeaks++
				t.Logf("[TSPU ALERT] Conn %d chunk %d leaked full SNI (%d bytes)", cid, i, len(ch))
			}
			if i < 25 && len(ch) < 24 {
				tinyCount++
			}
			// Проверка открытого текста запрещённых сигнатур
			low := bytes.ToLower(ch)
			if bytes.Contains(low, []byte("x-stream-edge")) || bytes.Contains(low, []byte("x_padding")) || bytes.Contains(low, []byte("set-cookie: rw_edge")) {
				t.Fatalf("[TSPU DETECTED] Forbidden signature leaked on wire in conn %d", cid)
			}
		}
		if tinyCount > 15 {
			tinyStormConns++
		}

		appLens := extractTLSRecordLengths(chunks)
		for _, l := range appLens {
			totalAppRecords++
			lenHistogram[l]++
		}
	}

	if sniLeaks > 0 {
		t.Fatalf("[TSPU FAIL] SNI found intact in %d wire chunks despite TLS fragmentation", sniLeaks)
	}
	if tinyStormConns > 0 {
		t.Fatalf("[TSPU FAIL] Micro-fragment storm detected on %d connections", tinyStormConns)
	}

	// Проверяем разброс длин TLS Application Data (не должно быть >25% пакетов одного фиксированного размера!)
	maxSameCount := 0
	maxSameLen := 0
	for l, cnt := range lenHistogram {
		if cnt > maxSameCount {
			maxSameCount = cnt
			maxSameLen = l
		}
	}
	if totalAppRecords > 20 && float64(maxSameCount)/float64(totalAppRecords) > 0.25 {
		t.Fatalf("[TSPU FAIL] Fixed packet length anomaly: len=%d occurred %d/%d times", maxSameLen, maxSameCount, totalAppRecords)
	}

	t.Logf("[TSPU SANDBOX PASS] Conns=%d | TLS Records=%d | UniqueLengths=%d | TopLen=%d(%d) | 2MB BiDi Speed=%.1f MB/s | AvgPing=%v",
		len(connsSnapshot), totalAppRecords, len(lenHistogram), maxSameLen, maxSameCount, mbps, totalPing/10)
}
