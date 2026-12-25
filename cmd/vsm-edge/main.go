package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"vsm-core/pkg/camouflage"
	"vsm-core/pkg/panel"
	"vsm-core/pkg/proto"
	"vsm-core/pkg/vsm"
)

func runKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	outDir := fs.String("out-dir", "./configs", "Directory for generated server.json and client.json")
	domain := fs.String("domain", "https://stream.example.ru", "Public VSM domain URL")
	decoy := fs.String("decoy", "https://example.org", "Target decoy website URL to reverse-proxy")
	userName := fs.String("user", "main", "Initial username label")
	panelAddr := fs.String("panel-addr", "127.0.0.1:2053", "Web management panel listen address")
	panelPass := fs.String("panel-pass", "", "Initial panel admin password (empty = auto-generate random)")
	transport := fs.String("transport", "xhttp", "Client transport: xhttp | ws")
	xhttpMode := fs.String("xhttp-mode", "packet-up", "XHTTP mode: packet-up (Yandex CDN/CDNvideo/TurboFlair/cdnnow!/CF) | stream-one")
	fallbackCDNs := fs.String("fallback-cdns", "", "Comma-separated fallback CDN base URLs (Multi-CDN failover), e.g. https://cdn1.example.ru,https://cdn2.example.com")
	packetDownlinkMaxSec := fs.Int("packet-downlink-max-sec", 55, "Max downlink-GET rotation interval in seconds (45-90; 55 default, 90 for Cloudflare)")
	_ = fs.Parse(args)

	rawPass := strings.TrimSpace(*panelPass)
	if rawPass == "" {
		rawPass = panel.GenerateRandomHex(8)
	}

	privHex, pubHex, err := proto.GenerateX25519Keypair()
	if err != nil {
		log.Fatalf("keygen error: %v", err)
	}
	pskHex, err := proto.GenerateUserPSKHex()
	if err != nil {
		log.Fatalf("psk error: %v", err)
	}
	// PQ-гибридный handshake: seed ML-KEM-768 для сервера, публичный ключ —
	// в клиентский конфиг и vsm:// URI (параметр &pq=).
	pqPrivB64, err := proto.GeneratePQSeedB64()
	if err != nil {
		log.Fatalf("pq keygen error: %v", err)
	}
	pqPubB64, err := proto.DerivePQPublicKeyB64(pqPrivB64)
	if err != nil {
		log.Fatalf("pq pubkey error: %v", err)
	}
	passHash, err := panel.HashPassword(rawPass)
	if err != nil {
		log.Fatalf("password hash error: %v", err)
	}

	if err := os.MkdirAll(*outDir, 0755); err != nil {
		log.Fatalf("mkdir error: %v", err)
	}

	pubHost := strings.TrimPrefix(strings.TrimPrefix(strings.TrimRight(*domain, "/"), "https://"), "http://")
	subToken := panel.GenerateRandomHex(16)

	var fallbackList []string
	for _, f := range strings.Split(*fallbackCDNs, ",") {
		f = strings.TrimSpace(f)
		if f != "" {
			fallbackList = append(fallbackList, f)
		}
	}

	srvCfg := vsm.ServerConfig{
		ListenAddr:      "0.0.0.0:8443",
		PublicDomain:    pubHost,
		RelayUpstream:   *decoy,
		WSPathPrefix:    "/ws/events",
		XHTTPPathPrefix: "/live/hls/stream/",
		ServerPrivHex:   privHex,
		ServerPubHex:    pubHex,
		PQPrivateKey:    pqPrivB64,
		AllowPrivate:    false,
		RateLimitPerMin: 30,
		Transport: vsm.TransportTuning{
			MaxStreamsPerSession: 1024,
			YamuxWindowMB:        16,
			HandshakeTimeoutSec:  15,
			UDPSessionTimeoutSec: 90,
			PacketDownlinkMaxSec: *packetDownlinkMaxSec,
		},
		Camouflage: camouflage.SiteProfile{
			Mode:              "auto",
			SelectionStrategy: "random",
			WSPath:            "/ws/events",
			XHTTPPath:         "/live/hls/stream/{channel}/chunk-{seq}.ts",
			MaxAutoLinks:      2,
			MaxAssetsPerPage:  3,
			LandingPages: []camouflage.VisitPage{
				{Path: "/", Weight: 1, DelayMinMs: 120, DelayMaxMs: 420, FetchAssets: true},
			},
		},
		// Дефолты профиля клиента: транспорт, режим XHTTP, shaper, PQ-ключ и
		// Multi-CDN резервы попадают в vsm:// ссылки, /sub/<token> и экспорт client.json.
		ClientDefaults: vsm.ClientProfileDefaults{
			UTLSFingerprint:  "chrome",
			PoolSize:         6,
			RotationMinutes:  45,
			DoHServer:        "https://1.1.1.1/dns-query",
			Transport:        *transport,
			XHTTPMode:        *xhttpMode,
			ShaperProfile:    "balanced",
			PQPublicKey:      pqPubB64,
			FallbackBaseURLs: fallbackList,
			TLSFragment: camouflage.TLSFragConfig{
				Enabled: true, LengthMin: 120, LengthMax: 220, IntervalMinMs: 1, IntervalMaxMs: 3,
			},
			EcoCache: camouflage.EcoCacheConfig{
				Enabled: true, MinIntervalSec: 35, MaxIntervalSec: 95, MaxRatioPct: 3.0,
			},
		},
		Panel: vsm.PanelSettings{
			Enabled:      true,
			ListenAddr:   *panelAddr,
			BasePath:     "",
			Username:     "admin",
			PasswordHash: passHash,
			SessionKey:   panel.GenerateRandomHex(32),
		},
		Users: []proto.UserConfig{
			{
				Name:     *userName,
				PSKHex:   pskHex,
				Enabled:  proto.BoolPtr(true),
				SubToken: subToken,
			},
		},
	}

	cliCfg := vsm.ClientConfig{
		SocksListen:     "127.0.0.1:10808",
		HTTPListen:      "127.0.0.1:10809",
		PoolSize:        6,
		ServerPubHex:    pubHex,
		UserPSKHex:      pskHex,
		RotationMinutes: 45,
		Transport:       *transport,
		XHTTPMode:       *xhttpMode,
		PQPublicKey:     pqPubB64,
		ShaperProfile:   "balanced",
		Camouflage: camouflage.Config{
			BaseURL:              strings.TrimRight(*domain, "/"),
			FallbackBaseURLs:     fallbackList,
			PacketDownlinkMaxSec: *packetDownlinkMaxSec,
			DoHServer:            "https://1.1.1.1/dns-query",
			HandshakeTimeoutSec:  35,
			UserAgent:            camouflage.DefaultUA,
			UTLSFingerprint:      "chrome",
			FallbackChannels:     []string{"general", "news", "docs"},
			TLSFragment: camouflage.TLSFragConfig{
				Enabled:       true,
				LengthMin:     120,
				LengthMax:     220,
				IntervalMinMs: 1,
				IntervalMaxMs: 3,
			},
			EcoCache: camouflage.EcoCacheConfig{
				Enabled:        true,
				MinIntervalSec: 35,
				MaxIntervalSec: 95,
				MaxRatioPct:    3.0,
			},
			Profile: srvCfg.Camouflage,
		},
	}

	srvBytes, _ := json.MarshalIndent(srvCfg, "", "  ")
	cliBytes, _ := json.MarshalIndent(cliCfg, "", "  ")

	srvPath := filepath.Join(*outDir, "server.json")
	cliPath := filepath.Join(*outDir, "client.json")
	if err := os.WriteFile(srvPath, srvBytes, 0600); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(cliPath, cliBytes, 0600); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Generated:\n  Server: %s\n  Client: %s\nServerPub: %s\nUserPSK:   %s\nPanel:     http://%s (admin / %s)\n",
		srvPath, cliPath, pubHex, pskHex, *panelAddr, rawPass)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "keygen" {
		runKeygen(os.Args[2:])
		return
	}

	cfgPath := flag.String("config", "server.json", "Path to server config JSON")
	panelAddrFlag := flag.String("panel-addr", "", "Override panel listen address (e.g. 127.0.0.1:2053 or 0.0.0.0:2053)")
	flag.Parse()

	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatalf("[vsm-edge] cannot read config %s: %v", *cfgPath, err)
	}
	var cfg vsm.ServerConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Fatalf("[vsm-edge] bad config json: %v", err)
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "0.0.0.0:8443"
	}
	if *panelAddrFlag != "" {
		cfg.Panel.Enabled = true
		cfg.Panel.ListenAddr = *panelAddrFlag
	}

	edge, err := vsm.NewEdgeServer(cfg)
	if err != nil {
		log.Fatalf("[vsm-edge] init error: %v", err)
	}
	defer edge.Close()

	var panelCtrl *panel.Panel
	var panelSrv *http.Server
	if cfg.Panel.Enabled {
		pAddr := cfg.Panel.ListenAddr
		if pAddr == "" {
			pAddr = "127.0.0.1:2053"
		}
		p, err := panel.New(edge, *cfgPath)
		if err != nil {
			log.Fatalf("[vsm-panel] init error: %v", err)
		}
		panelCtrl = p
		panelSrv = &http.Server{
			Addr:              pAddr,
			Handler:           p.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		go func() {
			log.Printf("[vsm-panel] web UI listening on http://%s%s", pAddr, cfg.Panel.BasePath)
			if err := panelSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("[vsm-panel] error: %v", err)
			}
		}()
	}

	// V4: динамический TLS — tls.Config.GetCertificate резолвит сертификат на
	// каждом handshake, поэтому перезагрузка не рвёт живые сессии.
	certMgr, err := panel.NewDynamicCertManager(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		log.Fatalf("[vsm-edge] tls init: %v", err)
	}
	if panelCtrl != nil {
		panelCtrl.SetCertManager(certMgr)
	}

	// V4: полная перезагрузка (конфиг с диска + TLS) — один путь для SIGHUP
	// (unix build-тег) и POST /api/reload панели. Живые сессии не разрываются.
	doFullReload := func() error {
		raw, rerr := os.ReadFile(*cfgPath)
		if rerr != nil {
			return fmt.Errorf("cannot read config %s: %w", *cfgPath, rerr)
		}
		var next vsm.ServerConfig
		if jerr := json.Unmarshal(raw, &next); jerr != nil {
			return fmt.Errorf("bad config json: %w", jerr)
		}
		if uerr := edge.UpdateConfig(next); uerr != nil {
			return uerr
		}
		if certMgr != nil && next.TLSCertFile != "" && next.TLSKeyFile != "" {
			certMgr.SetPaths(next.TLSCertFile, next.TLSKeyFile)
			if terr := certMgr.Reload(); terr != nil {
				return terr
			}
		}
		log.Printf("[vsm-edge] config + TLS reloaded (hot-reload, live sessions intact)")
		return nil
	}
	if panelCtrl != nil {
		panelCtrl.SetReloader(doFullReload)
	}
	stopSIGHUP := panel.WatchSIGHUP(func() { _ = doFullReload() })
	defer stopSIGHUP()

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           edge,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("[vsm-edge] listening on %s -> decoy %s (ws: %s, users: %d)", cfg.ListenAddr, cfg.RelayUpstream, cfg.WSPathPrefix, len(cfg.Users))
		if certMgr != nil {
			srv.TLSConfig = &tls.Config{
				MinVersion:     tls.VersionTLS12,
				NextProtos:     []string{"h2", "http/1.1"},
				GetCertificate: certMgr.GetCertificate,
			}
			errCh <- srv.ListenAndServeTLS("", "")
		} else {
			errCh <- srv.ListenAndServe()
		}
	}()

	select {
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			log.Fatalf("[vsm-edge] server error: %v", err)
		}
	case <-sigCtx.Done():
		log.Printf("[vsm-edge] получен сигнал остановки, выполняем graceful shutdown...")
		// 1. Прекращаем приём новых сессий; живые продолжают работать.
		edge.StartDraining()
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
		if panelSrv != nil {
			_ = panelSrv.Shutdown(shCtx)
		}
		// 2. Мягкий drain активных сессий до 5 c.
		if left := edge.DrainSessions(5 * time.Second); left > 0 {
			log.Printf("[vsm-edge] drain завершён по дедлайну, активных сессий осталось: %d", left)
		}
		// 3. Гарантированный сброс статистики трафика на диск.
		if panelCtrl != nil {
			if err := panelCtrl.SaveState(); err != nil {
				log.Printf("[vsm-panel] failed to flush traffic stats on shutdown: %v", err)
			} else {
				log.Printf("[vsm-panel] статистика трафика сохранена в %s", *cfgPath)
			}
		}
		edge.Close()
		log.Printf("[vsm-edge] остановлен корректно")
	}
}
