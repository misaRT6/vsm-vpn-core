package vpn_test

import (
	"context"
	"crypto/ecdh"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"

	"rutwis-vpn/pkg/camouflage"
	"rutwis-vpn/pkg/proto"
)

func TestFullMimicryTunnelAndChatPassthrough(t *testing.T) {
	privHex, pubHex, err := proto.GenerateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	pskHex, err := proto.GenerateUserPSKHex()
	if err != nil {
		t.Fatal(err)
	}
	srvPriv, err := proto.ParseX25519Priv(privHex)
	if err != nil {
		t.Fatal(err)
	}
	srvPub, err := proto.ParseX25519Pub(pubHex)
	if err != nil {
		t.Fatal(err)
	}
	psk, uid, err := proto.ParseUserPSK(pskHex)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := proto.NewUserRegistry([]proto.UserConfig{{Name: "judge", PSKHex: pskHex}})
	if err != nil {
		t.Fatal(err)
	}
	nonces := proto.NewNonceCache()

	// Локальный эхо-сервер как имитация внешнего сайта за VPN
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

	var upgrader = websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	visitedCatalog := false
	visitedMaster := false
	visitedVariant := false
	visitedThumb := false
	chatEchoOK := false

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>Rutwis</html>"))
	})
	mux.HandleFunc("/css/style.css", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("body{color:#fff}"))
	})
	mux.HandleFunc("/live/catalog", func(w http.ResponseWriter, r *http.Request) {
		visitedCatalog = true
		_ = json.NewEncoder(w).Encode(map[string]any{
			"streams": []map[string]any{
				{"login": "offline_ch", "live": false},
				{"login": "nix", "live": true},
			},
		})
	})
	mux.HandleFunc("/watch.html", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>watch</html>"))
	})
	mux.HandleFunc("/media/thumb/", func(w http.ResponseWriter, r *http.Request) {
		visitedThumb = true
		_, _ = w.Write([]byte("JFIF"))
	})
	mux.HandleFunc("/live/channel/nix", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"channel": map[string]any{"login": "nix", "live": true},
			"relay": map[string]any{
				"hlsUrl":     "/live/hls/master/nix.m3u8",
				"serverTime": time.Now().UnixMilli(),
			},
		})
	})
	mux.HandleFunc("/live/hls/master/nix.m3u8", func(w http.ResponseWriter, r *http.Request) {
		visitedMaster = true
		_, _ = w.Write([]byte("#EXTM3U\n/live/hls/variant/nix/abc/def.m3u8\n"))
	})
	mux.HandleFunc("/live/hls/variant/nix/abc/def.m3u8", func(w http.ResponseWriter, r *http.Request) {
		visitedVariant = true
		_, _ = w.Write([]byte("#EXTM3U\n/live/hls/stream/nix/chunk-123-xyz.ts\n"))
	})
	mux.HandleFunc("/live/hls/stream/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("TS"))
	})
	mux.HandleFunc("/live/chat/", func(w http.ResponseWriter, r *http.Request) {
		// Проверяем отсутствие палевных заголовков
		for k := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-stream-edge") {
				t.Errorf("unexpected custom header leaked: %s", k)
			}
		}
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		mt, first, err := ws.ReadMessage()
		if err != nil {
			_ = ws.Close()
			return
		}
		if mt == websocket.TextMessage {
			// Прозрачный чат
			chatEchoOK = true
			_ = ws.WriteMessage(websocket.TextMessage, first)
			_ = ws.Close()
			return
		}
		keys, ack, err := proto.VerifyClientHandshake(first, srvPriv, reg, nonces)
		if err != nil {
			_ = ws.Close()
			return
		}
		_ = ws.WriteMessage(websocket.BinaryMessage, ack)
		aeadConn := proto.NewAEADWSConn(ws, false, keys)
		ymCfg := yamux.DefaultConfig()
		ymCfg.LogOutput = io.Discard
		sess, err := yamux.Server(aeadConn, ymCfg)
		if err != nil {
			return
		}
		defer sess.Close()
		for {
			st, err := sess.AcceptStream()
			if err != nil {
				return
			}
			go func(s net.Conn) {
				defer s.Close()
				cmd, host, port, err := proto.ReadStreamHeader(s)
				if err != nil || cmd != proto.CmdTCP {
					return
				}
				dst, err := net.Dial("tcp", proto.JoinHostPort(host, port))
				if err != nil {
					return
				}
				proto.RelayBiDi(s, dst)
			}(st)
		}
	})

	tlsSrv := httptest.NewTLSServer(mux)
	defer tlsSrv.Close()

	// 1. Проверяем эмуляцию захода + выбор живого канала + туннель
	eng, err := camouflage.NewBrowserEngine(camouflage.Config{
		BaseURL:             tlsSrv.URL,
		HandshakeTimeoutSec: 45,
		InsecureSkipVerify:  true,
		TLSFragment: camouflage.TLSFragConfig{
			Enabled:       true,
			LengthMin:     10,
			LengthMax:     25,
			IntervalMinMs: 1,
			IntervalMaxMs: 3,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	visit, err := eng.EmulateVisit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if visit.Channel != "nix" {
		t.Fatalf("expected live channel nix, got %s", visit.Channel)
	}
	if !visitedCatalog || !visitedMaster || !visitedVariant || !visitedThumb {
		t.Fatalf("mimicry incomplete: catalog=%v master=%v variant=%v thumb=%v", visitedCatalog, visitedMaster, visitedVariant, visitedThumb)
	}

	// 2. Проверяем прозрачный текстовый чат через ту же точку /live/chat/nix
	cWS, err := eng.DialWSS(ctx, visit)
	if err != nil {
		t.Fatal(err)
	}
	_ = cWS.WriteMessage(websocket.TextMessage, []byte(`{"type":"ping"}`))
	mt, reply, err := cWS.ReadMessage()
	_ = cWS.Close()
	if err != nil || mt != websocket.TextMessage || string(reply) != `{"type":"ping"}` || !chatEchoOK {
		t.Fatalf("chat passthrough failed: err=%v mt=%d reply=%q", err, mt, string(reply))
	}

	// 3. Поднимаем замаскированный VPN-туннель с особым крипто-пакетом
	vpnWS, err := eng.DialWSS(ctx, visit)
	if err != nil {
		t.Fatal(err)
	}
	pkt, c2s, s2c, hsKey, nonce, err := proto.BuildClientHandshake(srvPub, psk, uid, visit.ServerTimeMs)
	if err != nil {
		t.Fatal(err)
	}
	if err := vpnWS.WriteMessage(websocket.BinaryMessage, pkt); err != nil {
		t.Fatal(err)
	}
	mt, ack, err := vpnWS.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage {
		t.Fatalf("expected binary ack, got err=%v mt=%d", err, mt)
	}
	cliKeys, err := proto.OpenServerAck(ack, hsKey, c2s, s2c, pkt[:proto.EphPubSize], nonce)
	if err != nil {
		t.Fatal(err)
	}

	aeadCli := proto.NewAEADWSConn(vpnWS, true, cliKeys)
	ymCliCfg := yamux.DefaultConfig()
	ymCliCfg.LogOutput = io.Discard
	ymCli, err := yamux.Client(aeadCli, ymCliCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ymCli.Close()

	// 4. Гоним данные через туннель к локальному эхо-серверу и замеряем RTT
	t0 := time.Now()
	st, err := ymCli.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	addr := echoLn.Addr().(*net.TCPAddr)
	if err := proto.WriteStreamHeader(st, proto.CmdTCP, "127.0.0.1", uint16(addr.Port)); err != nil {
		t.Fatal(err)
	}

	payload := []byte("RUTWIS_CUSTOM_VPN_SPEED_PING_OK_" + strings.Repeat("A", 16384))
	if _, err := st.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	rtt := time.Since(t0)

	if string(got) != string(payload) {
		t.Fatal("echo payload mismatch")
	}
	t.Logf("E2E custom VPN (uTLS+TLSFrag+Emulate+X25519+AEAD+Yamux) 16KB RTT: %v", rtt)
}

var _ = (*ecdh.PublicKey)(nil)
