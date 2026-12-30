package vsm

import (
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"

	"vsm-core/pkg/camouflage"
	"vsm-core/pkg/proto"
)

type ClientConfig struct {
	SocksListen     string            `json:"socksListen"`
	HTTPListen      string            `json:"httpListen"`
	Transport       string            `json:"transport,omitempty"` // "xhttp" (default/auto) | "ws"
	XHTTPMode       string            `json:"xhttpMode,omitempty"` // "stream-one" (default) | "packet-up"
	PoolSize        int               `json:"poolSize"`
	ServerPubHex    string            `json:"serverPubHex"`
	UserPSKHex      string            `json:"userPskHex"`
	RotationMinutes int               `json:"rotationMinutes"`
	Camouflage      camouflage.Config `json:"camouflage"`
	// PQPublicKey — публичный ключ ML-KEM-768 сервера (base64url, из vsm:// URI
	// или client.json). Задан — клиент применяет PQ-гибридный handshake
	// X25519+ML-KEM-768; пусто — классический X25519 (совместимость v2).
	PQPublicKey string `json:"pqPublicKey,omitempty"`
	// ShaperProfile — профиль адаптивного ML-DPI шейпера:
	// "balanced" (default) | "off" | "stealth".
	ShaperProfile string `json:"shaperProfile,omitempty"`
	// CamouflagePresetFile — путь к внешнему JSON-пресету камуфляжа
	// (универсальный Марковский движок визитов). Битый файл/JSON — мягкий
	// фоллбэк на встроенный профиль.
	CamouflagePresetFile string `json:"camouflagePresetFile,omitempty"`
	// CamouflagePresetInline — инлайн JSON-пресет (приоритет над файлом).
	CamouflagePresetInline string `json:"camouflagePresetInline,omitempty"`
	// H3Decoy — режим http3Decoy: часть decoy-запросов по QUIC/HTTP3,
	// при резке UDP/443 — кэш запрета на 10 минут и чистый H2 fhttp.
	H3Decoy bool `json:"h3Decoy,omitempty"`
	// BrowserProfile — согласованный браузерный отпечаток (VSM v5):
	// chrome133 (default) | firefox135 | safari18 | random (фиксируется на сессию).
	BrowserProfile string `json:"browserProfile,omitempty"`
	// HostHeader — домен для HTTP Host/:authority, отличный от SNI/BaseURL
	// (domain fronting, VSM v5). TLS SNI остаётся на CDN-домене.
	HostHeader string `json:"hostHeader,omitempty"`
	// MtuHint — MTU-подобный целевой размер чанка аплинка (VSM v5):
	// default 1380, клампится в [1200, 1500] — под 4G/5G без IP-фрагментации.
	MtuHint int `json:"mtuHint,omitempty"`
	// BackgroundChaff — фоновые decoy-GET мелких ассетов в простое > 45–120 c
	// (VSM v5, default false).
	BackgroundChaff bool `json:"backgroundChaff,omitempty"`
}

type ClientStats struct {
	ActiveSlots int    `json:"activeSlots"`
	TargetSlots int    `json:"targetSlots"`
	Channel     string `json:"channel"`
	VpnBytes    int64  `json:"vpnBytes"`
}

type poolSlot struct {
	sess      *yamux.Session
	createdAt time.Time
}

// Client — готовый встраиваемый транспортный клиент протокола VSM v2.
// Поддерживает стандартный DialContext(ctx, network, addr) для интеграции в любое Go VPN-приложение.
type Client struct {
	cfg       ClientConfig
	serverPub *ecdh.PublicKey
	psk       [32]byte
	userID    [8]byte
	pqPub     *mlkem.EncapsulationKey768 // nil = классический handshake
	browser   *camouflage.BrowserEngine

	mu             sync.RWMutex
	slots          []*poolSlot
	curVisit       *camouflage.SessionContext
	vpnBytes       atomic.Int64
	chaffClock     camouflage.ActivityClock // часы простоя для backgroundChaff
	rrCounter      atomic.Uint64
	scalingUp      atomic.Bool
	xhttpDisabled  atomic.Bool
	dialFailStreak atomic.Int64 // серия неудач поднятия туннеля (триггер смены CDN)
	runCtx         context.Context
	cancel         context.CancelFunc
	closed         atomic.Bool
}

func NewClient(cfg ClientConfig) (*Client, error) {
	pub, err := proto.ParseX25519Pub(cfg.ServerPubHex)
	if err != nil {
		return nil, fmt.Errorf("invalid serverPubHex: %w", err)
	}
	psk, uid, err := proto.ParseUserPSK(cfg.UserPSKHex)
	if err != nil {
		return nil, fmt.Errorf("invalid userPskHex: %w", err)
	}
	var pqPub *mlkem.EncapsulationKey768
	if cfg.PQPublicKey != "" {
		pqPub, err = proto.ParsePQPublicKeyB64(cfg.PQPublicKey)
		if err != nil {
			return nil, fmt.Errorf("invalid pqPublicKey: %w", err)
		}
	}
	// Пресет камуфляжа и H3-режим переносятся в конфиг движка декоя.
	if cfg.Camouflage.PresetFile == "" && cfg.CamouflagePresetFile != "" {
		cfg.Camouflage.PresetFile = cfg.CamouflagePresetFile
	}
	if cfg.Camouflage.PresetInline == "" && cfg.CamouflagePresetInline != "" {
		cfg.Camouflage.PresetInline = cfg.CamouflagePresetInline
	}
	if cfg.H3Decoy {
		cfg.Camouflage.HTTP3Decoy = true
	}
	// VSM v5: domain fronting, MTU-хинт и фоновый chaff переносятся в движок декоя/шейпер.
	if cfg.HostHeader != "" {
		cfg.Camouflage.HostHeader = strings.TrimSpace(cfg.HostHeader)
	}
	if cfg.BrowserProfile != "" && cfg.Camouflage.BrowserProfile == "" {
		cfg.Camouflage.BrowserProfile = cfg.BrowserProfile
	}
	if cfg.BackgroundChaff {
		cfg.Camouflage.BackgroundChaff = true
	}
	br, err := camouflage.NewBrowserEngine(cfg.Camouflage)
	if err != nil {
		return nil, err
	}
	if cfg.PoolSize <= 0 {
		// Стартуем с 1 стелс-слота, но под многопоточной нагрузкой лениво масштабируемся до 6 слотов
		cfg.PoolSize = 6
	}
	if cfg.RotationMinutes <= 0 {
		cfg.RotationMinutes = 35
	}
	return &Client{
		cfg:       cfg,
		serverPub: pub,
		psk:       psk,
		userID:    uid,
		pqPub:     pqPub,
		browser:   br,
	}, nil
}

// buildHandshake формирует handshake-пакет: PQ-гибрид (X25519+ML-KEM-768),
// если ключ сервера сконфигурирован, иначе классический X25519.
func (c *Client) buildHandshake(serverTimeMs int64) (packet []byte, c2sKey, s2cKey, hsKey []byte, nonce [proto.NonceSize]byte, err error) {
	if c.pqPub != nil {
		return proto.BuildClientHandshakePQ(c.serverPub, c.pqPub, c.psk, c.userID, serverTimeMs)
	}
	return proto.BuildClientHandshake(c.serverPub, c.psk, c.userID, serverTimeMs)
}

func (c *Client) SetRawDialer(fn func(ctx context.Context, network, addr string) (net.Conn, error)) {
	c.browser.SetRawDialer(fn)
}

func (c *Client) wrapYamuxClient(aeadConn net.Conn) (*poolSlot, error) {
	ymCfg := yamux.DefaultConfig()
	// Отключаем периодический yamux keepalive (устраняет 47-секундный пик в простое — живучесть держит рандомный jitterHeartbeat)
	ymCfg.EnableKeepAlive = false
	ymCfg.ConnectionWriteTimeout = 30 * time.Second
	ymCfg.MaxStreamWindowSize = 16 * 1024 * 1024
	ymCfg.AcceptBacklog = 1024
	ymCfg.LogOutput = io.Discard

	// Adaptive ML-DPI shaper (coalescing аплинка + burst-shaping даунлинка)
	// поверх AEAD-конна, под yamux — общий слой для всех трёх транспортов.
	// VSM v5: порог слияния адаптируется под mtuHint (4G/5G, без IP-фрагментации).
	if prof := proto.ParseShaperProfile(c.cfg.ShaperProfile); prof != proto.ShaperOff {
		aeadConn = proto.NewShapedConnWithMTU(aeadConn, prof, c.cfg.MtuHint)
	}

	ymSess, err := yamux.Client(aeadConn, ymCfg)
	if err != nil {
		_ = aeadConn.Close()
		return nil, err
	}
	return &poolSlot{sess: ymSess, createdAt: time.Now()}, nil
}

func (c *Client) dialOneXHTTPTunnel(ctx context.Context, visit *camouflage.SessionContext) (*poolSlot, error) {
	pkt, c2sKey, s2cKey, hsKey, reqNonce, err := c.buildHandshake(visit.CurrentServerTimeMs())
	if err != nil {
		return nil, err
	}
	ephPub := pkt[:proto.EphPubSize]

	pr, pw := io.Pipe()
	streamCtx, cancelStream := context.WithCancel(c.runCtx)
	if c.runCtx == nil {
		streamCtx, cancelStream = context.WithCancel(context.Background())
	}

	// Пишем handshake в pipe асинхронно, чтобы HTTP/2 POST сразу отправил его в первом DATA-фрейме.
	hsErrCh := make(chan error, 1)
	go func() {
		hsErrCh <- proto.WriteXHTTPHandshakeFrame(pw, pkt)
	}()

	type dialRes struct {
		resp *http.Response
		err  error
	}
	resCh := make(chan dialRes, 1)
	go func() {
		resp, err := c.browser.DialXHTTP(streamCtx, visit, pr)
		resCh <- dialRes{resp: resp, err: err}
	}()

	var resp *http.Response
	select {
	case <-ctx.Done():
		cancelStream()
		_ = pw.Close()
		return nil, ctx.Err()
	case r := <-resCh:
		if r.err != nil {
			cancelStream()
			_ = pw.Close()
			return nil, r.err
		}
		resp = r.resp
	}

	if hsErr := <-hsErrCh; hsErr != nil {
		cancelStream()
		_ = pw.Close()
		_ = resp.Body.Close()
		return nil, hsErr
	}

	// Читаем серверный ACK-фрейм с таймаутом
	type ackRes struct {
		data []byte
		err  error
	}
	ackCh := make(chan ackRes, 1)
	go func() {
		d, err := proto.ReadXHTTPHandshakeFrame(resp.Body, 4096)
		ackCh <- ackRes{data: d, err: err}
	}()

	var ackData []byte
	select {
	case <-ctx.Done():
		cancelStream()
		_ = pw.Close()
		_ = resp.Body.Close()
		return nil, ctx.Err()
	case <-time.After(15 * time.Second):
		cancelStream()
		_ = pw.Close()
		_ = resp.Body.Close()
		return nil, errors.New("xhttp handshake ack timeout")
	case ar := <-ackCh:
		if ar.err != nil {
			cancelStream()
			_ = pw.Close()
			_ = resp.Body.Close()
			return nil, fmt.Errorf("xhttp handshake ack failed: %w", ar.err)
		}
		ackData = ar.data
	}

	keys, err := proto.OpenServerAck(ackData, hsKey, c2sKey, s2cKey, ephPub, reqNonce, true)
	if err != nil {
		cancelStream()
		_ = pw.Close()
		_ = resp.Body.Close()
		return nil, err
	}

	aeadConn := proto.NewAEADStreamConn(
		resp.Body,
		pw,
		nil,
		func() error {
			cancelStream()
			_ = pw.Close()
			return resp.Body.Close()
		},
		c.cfg.Camouflage.BaseURL,
		true,
		keys,
	)
	return c.wrapYamuxClient(aeadConn)
}

func (c *Client) dialOneWSTunnel(ctx context.Context, visit *camouflage.SessionContext) (*poolSlot, error) {
	ws, err := c.browser.DialWSS(ctx, visit)
	if err != nil {
		return nil, err
	}

	pkt, c2sKey, s2cKey, hsKey, reqNonce, err := c.buildHandshake(visit.CurrentServerTimeMs())
	if err != nil {
		_ = ws.Close()
		return nil, err
	}
	ephPub := pkt[:proto.EphPubSize]

	_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := ws.WriteMessage(websocket.BinaryMessage, pkt); err != nil {
		_ = ws.Close()
		return nil, err
	}
	_ = ws.SetWriteDeadline(time.Time{})

	_ = ws.SetReadDeadline(time.Now().Add(15 * time.Second))
	mt, ackData, err := ws.ReadMessage()
	_ = ws.SetReadDeadline(time.Time{})
	if err != nil || mt != websocket.BinaryMessage {
		_ = ws.Close()
		return nil, errors.New("handshake failed or unexpected response")
	}

	keys, err := proto.OpenServerAck(ackData, hsKey, c2sKey, s2cKey, ephPub, reqNonce, true)
	if err != nil {
		_ = ws.Close()
		return nil, err
	}

	aeadConn := proto.NewAEADWSConn(ws, true, keys)
	return c.wrapYamuxClient(aeadConn)
}

func (c *Client) dialOneTunnel(ctx context.Context, visit *camouflage.SessionContext) (*poolSlot, error) {
	tr := strings.ToLower(strings.TrimSpace(c.cfg.Transport))
	if tr == "ws" || tr == "websocket" {
		return c.dialOneWSTunnel(ctx, visit)
	}
	// packet-up режим: раздельные CDN-совместимые POST/GET (включается конфигом xhttpMode).
	if strings.EqualFold(strings.TrimSpace(c.cfg.XHTTPMode), "packet-up") {
		return c.dialPacketUpTunnel(ctx, visit)
	}
	// В авто-режиме ("" / "auto"), если уже известно что сервер без HTTP/2 или XHTTP отклонён,
	// сразу идём в WSS без лишнего TCP-подключения.
	if tr != "xhttp" && tr != "h2" && (c.xhttpDisabled.Load() || !c.browser.SupportsH2()) {
		return c.dialOneWSTunnel(ctx, visit)
	}
	slot, err := c.dialOneXHTTPTunnel(ctx, visit)
	if err == nil {
		return slot, nil
	}
	if tr == "xhttp" || tr == "h2" {
		return nil, err
	}
	c.xhttpDisabled.Store(true)
	log.Printf("[VSM] XHTTP unavailable (%v), falling back to WSS", err)
	return c.dialOneWSTunnel(ctx, visit)
}

func (c *Client) Start(parentCtx context.Context) error {
	runCtx, cancel := context.WithCancel(parentCtx)
	c.mu.Lock()
	c.runCtx = runCtx
	c.cancel = cancel
	c.mu.Unlock()

	timeout := time.Duration(c.cfg.Camouflage.HandshakeTimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	initCtx, initCancel := context.WithTimeout(runCtx, timeout)
	defer initCancel()

	log.Printf("[vsm-client] эмулируем заход на сайт (лимит %v)...", timeout)
	// Multi-CDN: при недоступности текущего CDN ensureVisitWithFailover сам
	// переключится и выполнит натуральный заход УЖЕ на новом CDN.
	visit, err := c.ensureVisitWithFailover(initCtx, "start probe failed")
	if err != nil {
		cancel()
		return err
	}
	log.Printf("[vsm-client] выбран живой канал #%s на CDN %s (сегментов для кэша: %d)", visit.Channel, c.browser.ActiveCDN(), len(visit.SegmentURLs))

	c.mu.Lock()
	c.curVisit = visit
	c.mu.Unlock()

	// Анти-DPI: на старте открываем ровно 1 WSS-соединение (как обычный браузерный чат),
	// без подозрительного веера из 4 параллельных WSS за 500 мс.
	// Остальные слоты до cfg.PoolSize поднимаются лениво по реальной нагрузке (maybeScalePool).
	slot, err := c.dialOneTunnel(initCtx, visit)
	if err != nil {
		// CDN мог умереть между заходом и dial — пробуем остальные CDN
		// (каждый с обязательным EmulateVisit перед туннелем).
		slot, visit, err = c.redialWithFailover(initCtx, err)
		if err != nil {
			cancel()
			return fmt.Errorf("failed to open initial tunnel: %w", err)
		}
		c.mu.Lock()
		c.curVisit = visit
		c.mu.Unlock()
	}

	c.mu.Lock()
	c.slots = []*poolSlot{slot}
	c.mu.Unlock()

	log.Printf("[vsm-client] поднят базовый слот 1/%d на #%s (авто-масштабирование по нагрузке)", c.cfg.PoolSize, visit.Channel)

	go c.maintainPool(runCtx)
	go c.browser.RunEcoCache(runCtx, c.getVisit, &c.vpnBytes)
	// VSM v5: фоновый decoy-chaff в простое (default false) — часы простоя
	// двигает OpenTargetStream на каждом потоке пользователя. Базовый Ping
	// фиксирует старт сессии: idle считается от последней активности.
	if c.cfg.BackgroundChaff {
		c.chaffClock.Ping()
		go camouflage.RunChaff(runCtx, c.browser, &c.chaffClock, c.getVisit)
	}
	return nil
}

func (c *Client) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	c.mu.Lock()
	cancel := c.cancel
	slots := c.slots
	c.slots = nil
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	for _, s := range slots {
		_ = s.sess.Close()
	}
	if c.browser != nil {
		c.browser.Close()
	}
	return nil
}

func (c *Client) Stats() ClientStats {
	c.mu.RLock()
	defer c.mu.RUnlock()
	active := 0
	for _, s := range c.slots {
		if !s.sess.IsClosed() {
			active++
		}
	}
	ch := ""
	if c.curVisit != nil {
		ch = c.curVisit.Channel
	}
	return ClientStats{
		ActiveSlots: active,
		TargetSlots: c.cfg.PoolSize,
		Channel:     ch,
		VpnBytes:    c.vpnBytes.Load(),
	}
}

func (c *Client) getVisit() *camouflage.SessionContext {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.curVisit
}

// ensureVisitWithFailover выполняет EmulateVisit; при недоступности текущего CDN
// переключается на следующий живой (если есть) и повторяет заход УЖЕ на новом CDN.
// Анти-DPI: туннель не поднимается до натурального EmulateVisit на новом CDN.
func (c *Client) ensureVisitWithFailover(ctx context.Context, reason string) (*camouflage.SessionContext, error) {
	visit, err := c.browser.EmulateVisit(ctx)
	if err == nil {
		return visit, nil
	}
	for attempt := 1; attempt < c.browser.CDNTotal(); attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !c.browser.SwitchToNextCDN(reason) {
			break
		}
		// Сброс кэшей предыдущего CDN: cachedIP/h2Unsupported сбрасывает движок,
		// xhttpDisabled — транспортный слой клиента.
		c.xhttpDisabled.Store(false)
		log.Printf("[vsm-client] CDN недоступен (%v) — переключение на %s, эмулируем заход", err, c.browser.ActiveCDN())
		visit, err = c.browser.EmulateVisit(ctx)
		if err == nil {
			return visit, nil
		}
	}
	return nil, err
}

// redialWithFailover — повторное поднятие туннеля со сменой CDN: каждый новый CDN
// проходит полный стелс-цикл (EmulateVisit → туннель), голых POST/GET на новом
// домене нет. Возвращает слот и обновлённый visit нового CDN.
func (c *Client) redialWithFailover(ctx context.Context, firstErr error) (*poolSlot, *camouflage.SessionContext, error) {
	err := firstErr
	for attempt := 1; attempt < c.browser.CDNTotal(); attempt++ {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if !c.browser.SwitchToNextCDN(err.Error()) {
			break
		}
		c.xhttpDisabled.Store(false)
		log.Printf("[vsm-client] туннель не поднялся (%v) — переключение на %s, эмулируем заход", err, c.browser.ActiveCDN())
		visit, verr := c.browser.EmulateVisit(ctx)
		if verr != nil {
			err = verr
			continue
		}
		slot, derr := c.dialOneTunnel(ctx, visit)
		if derr != nil {
			err = derr
			continue
		}
		return slot, visit, nil
	}
	return nil, nil, err
}

func (c *Client) maintainPool(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	rotAge := time.Duration(c.cfg.RotationMinutes) * time.Minute
	nextVisitRefresh := time.Now().Add(15 * time.Minute)
	probeTicks := 0
	probeFailStreak := 0

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		probeTicks++
		if time.Now().After(nextVisitRefresh) {
			nextVisitRefresh = time.Now().Add(time.Duration(12+int(time.Now().Unix()%10)) * time.Minute)
			rCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
			// Фоновое обновление визита НЕ переключает глобальный CDN под живыми
			// слотами (иначе активные сессии рвались бы каждые 15–20 мин).
			if v, err := c.browser.EmulateVisit(rCtx); err == nil {
				c.mu.Lock()
				c.curVisit = v
				c.mu.Unlock()
				log.Printf("[vsm-client] фоновый переход на канал #%s (CDN %s)", v.Channel, c.browser.ActiveCDN())
			}
			cancel()
		}

		c.mu.RLock()
		current := append([]*poolSlot(nil), c.slots...)
		visit := c.curVisit
		c.mu.RUnlock()

		var healthy []*poolSlot
		needSave := false
		for _, s := range current {
			if s.sess.IsClosed() {
				needSave = true
				continue
			}
			if time.Since(s.createdAt) > rotAge && len(healthy) >= 1 && (s.sess.NumStreams() == 0 || time.Since(s.createdAt) > rotAge*2) {
				_ = s.sess.Close()
				needSave = true
				continue
			}
			healthy = append(healthy, s)
		}

		// Idle-проба здоровья активного CDN: раз в ~20 c — лёгкий decoy GET /.
		// Требуем 2 провала подряд (гистерезис), чтобы единичный сетевой всплеск
		// не сносил все здоровые слоты пула.
		if len(healthy) > 0 && !c.closed.Load() && probeTicks%4 == 0 {
			pCtx, pCancel := context.WithTimeout(ctx, 10*time.Second)
			perr := c.browser.ProbeHealth(pCtx)
			pCancel()
			if perr == nil {
				probeFailStreak = 0
			} else {
				probeFailStreak++
				if probeFailStreak >= 2 {
					log.Printf("[vsm-client] проба CDN не прошла %d раз подряд (%v) — перестраиваем пул на резервном", probeFailStreak, perr)
					nCtx, nCancel := context.WithTimeout(ctx, 25*time.Second)
					slot, visit, ferr := c.redialWithFailover(nCtx, perr)
					if ferr == nil {
						// Старые слоты выводим из пула (новые потоки на них не пойдут),
						// но если на слоте есть живые потоки — даём им до 15 сек на завершение.
						for _, s := range healthy {
							if s.sess.NumStreams() == 0 {
								_ = s.sess.Close()
							} else {
								go func(old *poolSlot) {
									deadline := time.Now().Add(15 * time.Second)
									for time.Now().Before(deadline) && !old.sess.IsClosed() && old.sess.NumStreams() > 0 {
										time.Sleep(500 * time.Millisecond)
									}
									_ = old.sess.Close()
								}(s)
							}
						}
						healthy = []*poolSlot{slot}
						needSave = true
						probeFailStreak = 0
						c.dialFailStreak.Store(0)
						c.mu.Lock()
						c.curVisit = visit
						c.mu.Unlock()
					}
					nCancel()
				}
			}
		}

		// В простое поддерживаем минимум 1 живой слот (без веера из 4 WSS), а дополнительные слоты
		// поднимаются лениво через maybeScalePool при реальной многопоточной нагрузке.
		var newlyDialed []*poolSlot
		if len(healthy) < 1 && !c.closed.Load() {
			dCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			var err error
			if visit == nil {
				// visit потерян (неудачный refresh) — восстанавливаем через failover.
				visit, err = c.ensureVisitWithFailover(dCtx, "lost visit")
				if err == nil {
					c.mu.Lock()
					c.curVisit = visit
					c.mu.Unlock()
				}
			}
			var slot *poolSlot
			if err == nil {
				slot, err = c.dialOneTunnel(dCtx, visit)
			}
			if err != nil {
				// Одиночный сбой может быть транзиентным — переключаемся на другой CDN
				// только после серии (смерть CDN, блокировка ТСПУ, 502/504).
				if c.dialFailStreak.Add(1) >= 2 {
					slot, visit, err = c.redialWithFailover(dCtx, err)
					if err == nil {
						c.dialFailStreak.Store(0)
						c.mu.Lock()
						c.curVisit = visit
						c.mu.Unlock()
					}
				}
			} else {
				c.dialFailStreak.Store(0)
			}
			cancel()
			if err == nil {
				healthy = append(healthy, slot)
				newlyDialed = append(newlyDialed, slot)
				needSave = true
			}
		}

		if needSave {
			c.mu.Lock()
			if !c.closed.Load() {
				// Сливаем со слотами, добавленными maybeScalePool во время обхода —
				// иначе конкурентно добавленный слот теряется вместе с туннелем (утечка конна).
				c.slots = mergeLiveSlots(healthy, c.slots)
				c.mu.Unlock()
			} else {
				c.mu.Unlock()
				for _, s := range newlyDialed {
					_ = s.sess.Close()
				}
			}
		}
	}
}

// mergeLiveSlots добавляет к dst живые слоты из extra, которых там ещё нет.
func mergeLiveSlots(dst, extra []*poolSlot) []*poolSlot {
	merged := dst
	for _, s := range extra {
		if s.sess.IsClosed() {
			continue
		}
		found := false
		for _, d := range merged {
			if d == s {
				found = true
				break
			}
		}
		if !found {
			merged = append(merged, s)
		}
	}
	return merged
}

type countingConn struct {
	net.Conn
	counter *atomic.Int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.counter.Add(int64(n))
	}
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.counter.Add(int64(n))
	}
	return n, err
}

// maybeScalePool лениво добавляет 1 новый WSS-слот при росте многопоточной нагрузки,
// растягивая открытие по времени (без подозрительного веера соединений на старте).
func (c *Client) maybeScalePool(activeSlotCount int, minLoad int) {
	if c.closed.Load() || activeSlotCount >= c.cfg.PoolSize || minLoad < 2 {
		return
	}
	if !c.scalingUp.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer c.scalingUp.Store(false)
		c.mu.RLock()
		visit := c.curVisit
		ctx := c.runCtx
		c.mu.RUnlock()
		if visit == nil || ctx == nil || ctx.Err() != nil {
			return
		}
		// Естественный разброс перед открытием доп. слота под нагрузкой (без резкого веера WSS)
		camouflage.SleepJitter(ctx, 250, 900)
		if ctx.Err() != nil {
			return
		}
		dCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		slot, err := c.dialOneTunnel(dCtx, visit)
		cancel()
		if err != nil {
			return
		}
		c.mu.Lock()
		if !c.closed.Load() && len(c.slots) < c.cfg.PoolSize {
			c.slots = append(c.slots, slot)
			c.mu.Unlock()
		} else {
			c.mu.Unlock()
			_ = slot.sess.Close()
		}
	}()
}

// OpenTargetStream открывает TCP или UDP поток через наименее нагруженный слот пула.
func (c *Client) OpenTargetStream(cmd byte, host string, port uint16) (net.Conn, error) {
	// Часы простоя для chaff: любой пользовательский поток — активность.
	c.chaffClock.Ping()
	if c.closed.Load() {
		return nil, net.ErrClosed
	}
	c.mu.RLock()
	slots := c.slots
	c.mu.RUnlock()

	if len(slots) == 0 {
		return nil, errors.New("no active tunnel slots")
	}

	startIdx := int(c.rrCounter.Add(1) % uint64(len(slots)))
	// Сортируем кандидатов: пробуем наименее нагруженный живой слот, при сбое OpenStream
	// автоматически переключаемся на следующий живой слот (failover без обрыва запроса).
	tried := make([]bool, len(slots))
	var lastErr error
	for attempt := 0; attempt < len(slots); attempt++ {
		bestIdx := -1
		bestLoad := 1 << 30
		for i := 0; i < len(slots); i++ {
			idx := (startIdx + i) % len(slots)
			if tried[idx] {
				continue
			}
			s := slots[idx]
			if s.sess.IsClosed() {
				tried[idx] = true
				continue
			}
			streams := s.sess.NumStreams()
			if streams < bestLoad {
				bestLoad = streams
				bestIdx = idx
			}
		}
		if bestIdx < 0 {
			break
		}
		if attempt == 0 && len(slots) < c.cfg.PoolSize && bestLoad >= 2 {
			c.maybeScalePool(len(slots), bestLoad)
		}
		tried[bestIdx] = true
		stream, err := slots[bestIdx].sess.OpenStream()
		if err != nil {
			lastErr = err
			continue
		}
		if err := proto.WriteStreamHeader(stream, cmd, host, port); err != nil {
			_ = stream.Close()
			lastErr = err
			continue
		}
		return &countingConn{Conn: stream, counter: &c.vpnBytes}, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("all tunnel slots closed")
}

// DialContext — стандартный интерфейс net.Dialer для прямого встраивания в сторонние VPN-клиенты.
func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return nil, fmt.Errorf("invalid port: %s", portStr)
	}
	var cmd byte = proto.CmdTCP
	if network == "udp" || network == "udp4" || network == "udp6" {
		cmd = proto.CmdUDP
	}
	return c.OpenTargetStream(cmd, host, uint16(portNum))
}
