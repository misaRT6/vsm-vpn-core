package vpn_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"rutwis-vpn/pkg/camouflage"
	"rutwis-vpn/pkg/panel"
	"rutwis-vpn/pkg/proto"
	"rutwis-vpn/pkg/rutwisvpn"
)

func TestSecurityHardeningDisabledExpiredAndReplay(t *testing.T) {
	privHex, pubHex, _ := proto.GenerateX25519Keypair()
	pskActive, _ := proto.GenerateUserPSKHex()
	pskDisabled, _ := proto.GenerateUserPSKHex()
	pskExpired, _ := proto.GenerateUserPSKHex()

	srvPriv, _ := proto.ParseX25519Priv(privHex)
	srvPub, _ := proto.ParseX25519Pub(pubHex)

	reg, err := proto.NewUserRegistry([]proto.UserConfig{
		{Name: "active", PSKHex: pskActive, Enabled: proto.BoolPtr(true)},
		{Name: "disabled", PSKHex: pskDisabled, Enabled: proto.BoolPtr(false)},
		{Name: "expired", PSKHex: pskExpired, Enabled: proto.BoolPtr(true), ExpiresAt: time.Now().Unix() - 10},
	})
	if err != nil {
		t.Fatal(err)
	}
	nonces := proto.NewNonceCache()

	// Disabled user must be rejected
	pDis, idDis, _ := proto.ParseUserPSK(pskDisabled)
	pktDis, _, _, _, _, _ := proto.BuildClientHandshake(srvPub, pDis, idDis, time.Now().UnixMilli())
	if _, _, err := proto.VerifyClientHandshake(pktDis, srvPriv, reg, nonces); err != proto.ErrUserDisabled {
		t.Fatalf("expected ErrUserDisabled, got %v", err)
	}

	// Expired user must be rejected
	pExp, idExp, _ := proto.ParseUserPSK(pskExpired)
	pktExp, _, _, _, _, _ := proto.BuildClientHandshake(srvPub, pExp, idExp, time.Now().UnixMilli())
	if _, _, err := proto.VerifyClientHandshake(pktExp, srvPriv, reg, nonces); err != proto.ErrUserExpired {
		t.Fatalf("expected ErrUserExpired, got %v", err)
	}

	// Active user succeeds once, then replay is rejected
	pAct, idAct, _ := proto.ParseUserPSK(pskActive)
	pktAct, _, _, _, _, _ := proto.BuildClientHandshake(srvPub, pAct, idAct, time.Now().UnixMilli())
	if _, _, err := proto.VerifyClientHandshake(pktAct, srvPriv, reg, nonces); err != nil {
		t.Fatalf("expected active user to pass, got %v", err)
	}
	if _, _, err := proto.VerifyClientHandshake(pktAct, srvPriv, reg, nonces); err != proto.ErrReplay {
		t.Fatalf("expected ErrReplay, got %v", err)
	}
}

func TestUniversalSiteCamouflageAutoAndCustom(t *testing.T) {
	var visitedDocs atomic.Int32
	var visitedCSS atomic.Int32
	var hostHeaderSeen atomic.Value

	// Generic third-party decoy website (NOT Rutwis!)
	decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hostHeaderSeen.Store(r.Host)
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>Acme Docs</title><link rel="stylesheet" href="/assets/app.css"></head><body><a href="/docs/api">API</a><a href="/blog/post-1">Blog</a></body></html>`))
		case "/docs/api":
			visitedDocs.Add(1)
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>API</title><script src="/assets/app.js"></script></head><body>API Docs</body></html>`))
		case "/blog/post-1":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body>Blog Post</body></html>`))
		case "/assets/app.css", "/assets/app.js":
			visitedCSS.Add(1)
			_, _ = w.Write([]byte(`/* asset */`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer decoy.Close()

	// 1. Test live site probe
	probeRes, err := camouflage.ProbeDecoySite(context.Background(), decoy.URL, true)
	if err != nil {
		t.Fatalf("probe failed: %v", err)
	}
	if probeRes.Title != "Acme Docs" || len(probeRes.Pages) < 2 || len(probeRes.Assets) < 1 {
		t.Fatalf("unexpected probe result: %+v", probeRes)
	}

	// 2. Stand up EdgeServer with custom WS path & decoy upstream
	privHex, pubHex, _ := proto.GenerateX25519Keypair()
	pskHex, _ := proto.GenerateUserPSKHex()
	edge, err := rutwisvpn.NewEdgeServer(rutwisvpn.ServerConfig{
		RelayUpstream: decoy.URL,
		WSPathPrefix:  "/api/v2/stream/",
		ServerPrivHex: privHex,
		ServerPubHex:  pubHex,
		AllowPrivate:  true,
		Users:         []proto.UserConfig{{Name: "alice", PSKHex: pskHex}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer edge.Close()

	edgeSrv := httptest.NewServer(edge)
	defer edgeSrv.Close()

	// 3. Test custom mode visiting /docs/api + DialWSS on custom /api/v2/stream/{item}
	eng, err := camouflage.NewBrowserEngine(camouflage.Config{
		BaseURL:            edgeSrv.URL,
		InsecureSkipVerify: true,
		Profile: camouflage.SiteProfile{
			Mode:              "custom",
			SelectionStrategy: "fixed",
			WSPath:            "/api/v2/stream/{item}",
			LandingPages: []camouflage.VisitPage{
				{Path: "/docs/api", Weight: 1, FetchAssets: true},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	sess, err := eng.EmulateVisit(context.Background())
	if err != nil {
		t.Fatalf("EmulateVisit custom failed: %v", err)
	}
	if sess.VisitedPage != "/docs/api" || visitedDocs.Load() < 1 || visitedCSS.Load() < 1 {
		t.Fatalf("expected /docs/api and asset visit, got page=%s docs=%d css=%d", sess.VisitedPage, visitedDocs.Load(), visitedCSS.Load())
	}

	ws, err := eng.DialWSS(context.Background(), sess)
	if err != nil {
		t.Fatalf("DialWSS on custom path failed: %v", err)
	}
	defer ws.Close()

	// Verify VSM handshake works over custom WS path
	srvPub, _ := proto.ParseX25519Pub(pubHex)
	psk, uid, _ := proto.ParseUserPSK(pskHex)
	pkt, c2s, s2c, hsKey, nonce, _ := proto.BuildClientHandshake(srvPub, psk, uid, sess.ServerTimeMs)
	if err := ws.WriteMessage(2, pkt); err != nil {
		t.Fatal(err)
	}
	_, ack, err := ws.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := proto.OpenServerAck(ack, hsKey, c2s, s2c, pkt[:proto.EphPubSize], nonce); err != nil {
		t.Fatalf("server ack failed: %v", err)
	}
}

func TestPanelAuthCRUDQRAndHotReload(t *testing.T) {
	privHex, pubHex, _ := proto.GenerateX25519Keypair()
	pskHex, _ := proto.GenerateUserPSKHex()
	passHash, err := panel.HashPassword("s3cretPass")
	if err != nil {
		t.Fatal(err)
	}

	edge, err := rutwisvpn.NewEdgeServer(rutwisvpn.ServerConfig{
		ListenAddr:    "0.0.0.0:8443",
		PublicDomain:  "vpn.example.com:443",
		RelayUpstream: "https://example.org",
		WSPathPrefix:  "/ws/events",
		ServerPrivHex: privHex,
		ServerPubHex:  pubHex,
		Panel: rutwisvpn.PanelSettings{
			Enabled:      true,
			Username:     "admin",
			PasswordHash: passHash,
			SessionKey:   panel.GenerateRandomHex(32),
		},
		Users: []proto.UserConfig{{Name: "initial", PSKHex: pskHex, SubToken: "tok123"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer edge.Close()

	p, err := panel.New(edge, "")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p.Handler())
	defer srv.Close()

	// 1. Unauthenticated request must return 401
	resp, err := http.Get(srv.URL + "/api/stats")
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauth /api/stats, got %v %v", resp.StatusCode, err)
	}
	resp.Body.Close()

	// 2. Login
	loginBody := bytes.NewBufferString(`{"username":"admin","password":"s3cretPass"}`)
	resp, err = http.Post(srv.URL+"/api/login", "application/json", loginBody)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %v %v", resp.StatusCode, err)
	}
	cookies := resp.Cookies()
	resp.Body.Close()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie")
	}

	doAuthReq := func(method, path string, body string) *http.Response {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	// 3. Create new user via panel API
	r := doAuthReq(http.MethodPost, "/api/users", `{"name":"misa_phone","traffic_limit_bytes":10737418240,"max_sessions":3,"note":"Android"}`)
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("create user failed: %d", r.StatusCode)
	}
	r.Body.Close()

	// 4. Fetch user config + real PNG QR code + subscription link
	r = doAuthReq(http.MethodGet, "/api/users/misa_phone/config", "")
	var cfgResp struct {
		VSMURI    string `json:"vsmUri"`
		QRDataURL string `json:"qrDataUrl"`
		SubPath   string `json:"subPath"`
	}
	_ = json.NewDecoder(r.Body).Decode(&cfgResp)
	r.Body.Close()
	if !strings.HasPrefix(cfgResp.VSMURI, "vsm://") {
		t.Fatalf("invalid vsmUri: %s", cfgResp.VSMURI)
	}
	if !strings.HasPrefix(cfgResp.QRDataURL, "data:image/png;base64,") {
		t.Fatalf("expected real PNG QR code, got: %.40s", cfgResp.QRDataURL)
	}

	// 5. Public subscription endpoint returns base64 vsm:// link
	subResp, err := http.Get(srv.URL + cfgResp.SubPath)
	if err != nil || subResp.StatusCode != http.StatusOK {
		t.Fatalf("sub endpoint failed: %v %v", subResp.StatusCode, err)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(subResp.Body)
	subResp.Body.Close()
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(buf.String()))
	if err != nil || !strings.HasPrefix(string(decoded), "vsm://") {
		t.Fatalf("invalid subscription body: %q", string(decoded))
	}

	// 6. Hot-reload camouflage profile via panel API
	r = doAuthReq(http.MethodPut, "/api/camouflage", `{"relayUpstream":"https://docs.python.org","wsPathPrefix":"/api/ws/","profile":{"mode":"custom","selectionStrategy":"weighted","wsPath":"/api/ws/{item}","landingPages":[{"path":"/3/","weight":5,"fetchAssets":true}]}}`)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("camouflage update failed: %d", r.StatusCode)
	}
	r.Body.Close()
	if edge.Config().RelayUpstream != "https://docs.python.org" || edge.Config().WSPathPrefix != "/api/ws/" {
		t.Fatalf("hot-reload did not apply: %+v", edge.Config())
	}
}
