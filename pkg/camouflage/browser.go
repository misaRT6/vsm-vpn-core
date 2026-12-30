package camouflage

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andybalholm/brotli"
	fhttp "github.com/bogdanfinn/fhttp"
	fhttp2 "github.com/bogdanfinn/fhttp/http2"
	butls "github.com/bogdanfinn/utls"
	"github.com/gorilla/websocket"
	utls "github.com/refraction-networking/utls"
)

const (
	DefaultUA            = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
	DefaultEdgeUA        = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36 Edg/133.0.0.0"
	DefaultFirefoxUA     = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0"
	DefaultSafariUA      = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Safari/605.1.15"
	DefaultIOSUA         = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Mobile/15E148 Safari/604.1"
	ChromeSecCHUA        = `"Not(A:Brand";v="99", "Google Chrome";v="133", "Chromium";v="133"`
	ChromeAcceptEncoding = "gzip, deflate, br, zstd"
)

// DefaultUAForFingerprint возвращает User-Agent, строго соответствующий выбранному uTLS-отпечатку.
func DefaultUAForFingerprint(fp string) string {
	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "edge":
		return DefaultEdgeUA
	case "firefox":
		return DefaultFirefoxUA
	case "safari":
		return DefaultSafariUA
	case "ios":
		return DefaultIOSUA
	default:
		return DefaultUA
	}
}

type TLSFragConfig struct {
	Enabled       bool `json:"enabled"`
	LengthMin     int  `json:"lengthMin"`
	LengthMax     int  `json:"lengthMax"`
	IntervalMinMs int  `json:"intervalMinMs"`
	IntervalMaxMs int  `json:"intervalMaxMs"`
}

type EcoCacheConfig struct {
	Enabled        bool    `json:"enabled"`
	MinIntervalSec int     `json:"minIntervalSec"`
	MaxIntervalSec int     `json:"maxIntervalSec"`
	MaxRatioPct    float64 `json:"maxRatioPct"` // Макс % "холостого" кэш-трафика от объема VPN
}

// VisitPage описывает конкретную страницу сайта-приманки, на которую заходит VPN-пользователь.
type VisitPage struct {
	Path        string `json:"path"`
	Weight      int    `json:"weight,omitempty"`
	DelayMinMs  int    `json:"delayMinMs,omitempty"`
	DelayMaxMs  int    `json:"delayMaxMs,omitempty"`
	FetchAssets bool   `json:"fetchAssets,omitempty"`
}

// SiteProfile управляет универсальной маскировкой под любой сайт (auto-crawl, custom-сценарий или streaming).
type SiteProfile struct {
	Mode              string            `json:"mode,omitempty"`              // "auto" | "custom" | "streaming" (default "streaming")
	SelectionStrategy string            `json:"selectionStrategy,omitempty"` // "random" | "weighted" | "sequential" | "fixed"
	LandingPages      []VisitPage       `json:"landingPages,omitempty"`
	AssetPaths        []string          `json:"assetPaths,omitempty"`
	MaxAutoLinks      int               `json:"maxAutoLinks,omitempty"`
	MaxAssetsPerPage  int               `json:"maxAssetsPerPage,omitempty"`
	WSPath            string            `json:"wsPath,omitempty"`    // напр. "/ws/events", "/live/chat/{channel}"
	XHTTPPath         string            `json:"xhttpPath,omitempty"` // напр. "/live/hls/stream/{channel}/chunk-{seq}.ts"
	AcceptLanguage    string            `json:"acceptLanguage,omitempty"`
	CustomHeaders     map[string]string `json:"customHeaders,omitempty"`
}

type Config struct {
	BaseURL string `json:"baseUrl"`
	// PresetFile — путь к внешнему JSON-пресету камуфляжа (универсальный
	// Марковский движок визитов). Пусто/файл недоступен — встроенный профиль.
	PresetFile string `json:"presetFile,omitempty"`
	// PresetInline — инлайн JSON-пресет (приоритет над PresetFile).
	PresetInline string `json:"presetInline,omitempty"`
	// HTTP3Decoy — часть декой-запросов по реальному QUIC/HTTP3 как Chrome 133
	// (Chrome реагирует на Alt-Svc: h3=:443). При блокировке UDP/443 клиент
	// кэширует запрет H3 на 10 минут и работает чисто по H2 fhttp.
	HTTP3Decoy bool `json:"http3Decoy,omitempty"`
	// FallbackBaseURLs — резервные CDN-домены (Multi-CDN). При падении/блокировке
	// текущего CDN клиент переключается на первый живой из списка.
	FallbackBaseURLs []string `json:"fallbackBaseUrls,omitempty"`
	// BrowserProfile — согласованный браузерный отпечаток VSM v5:
	// "chrome133" (default) | "firefox135" | "safari18" | "random".
	// random фиксирует один профиль на всю сессию клиента.
	BrowserProfile string `json:"browserProfile,omitempty"`
	// ECHEnabled — Encrypted ClientHello (VSM v5): ECHConfigList резолвится
	// через DoH (RR type 65) и передаётся в uTLS handshake; при отсутствии
	// ECH у сервера — мгновенный фоллбэк на обычный ClientHello.
	ECHEnabled bool `json:"echEnabled,omitempty"`
	// HostHeader — домен для HTTP Host/:authority, отличного от SNI/BaseURL
	// (domain fronting через CDN). TLS SNI всегда остаётся на базовом домене.
	HostHeader string `json:"hostHeader,omitempty"`
	// BackgroundChaff — фоновые decoy-GET мелких ассетов в простое > 45–120 c
	// (VSM v5), чтобы idle-туннель не выглядел мёртвым соединением.
	BackgroundChaff bool `json:"backgroundChaff,omitempty"`
	// PacketDownlinkMaxSec — верхняя граница интервала ротации downlink-GET
	// packet-up (сек). Фактический интервал случаен в [45, max], по умолчанию
	// 45–55 с под 60s origin timeout Яндекс CDN / CDNvideo / cdnnow!, до 90 с
	// под Cloudflare. 0 = 55.
	PacketDownlinkMaxSec int            `json:"packetDownlinkMaxSec,omitempty"`
	EdgeIP               string         `json:"edgeIp"`
	DoHServer            string         `json:"dohServer"`
	HandshakeTimeoutSec  int            `json:"handshakeTimeoutSec"`
	InsecureSkipVerify   bool           `json:"insecureSkipVerify"`
	UserAgent            string         `json:"userAgent"`
	UTLSFingerprint      string         `json:"utlsFingerprint,omitempty"` // chrome | firefox | safari | edge | ios | random
	FallbackChannels     []string       `json:"fallbackChannels"`
	TLSFragment          TLSFragConfig  `json:"tlsFragment"`
	EcoCache             EcoCacheConfig `json:"ecoCache"`
	Profile              SiteProfile    `json:"profile,omitempty"`
}

type SessionContext struct {
	BaseURL       string // зафиксированный CDN baseURL на время жизни сессии
	Channel       string
	VisitedPage   string
	ServerTimeMs  int64
	ClockOffsetMs int64
	ThumbURL      string
	SegmentURLs   []string
	Referer       string

	// Служебные данные пресет-обхода (не сериализуются, не уходят в URI).
	visitedSet    map[string]bool
	stepsWalked   int
	assetsFetched []string
	firstPage     string // имя страницы входа (entry_weights) для тестов/телеметрии
}

// CurrentServerTimeMs возвращает актуальное серверное время с учётом смещения,
// чтобы реконнекты спустя >5 минут никогда не падали по ErrClockSkew.
func (s *SessionContext) CurrentServerTimeMs() int64 {
	if s == nil {
		return time.Now().UnixMilli()
	}
	return time.Now().UnixMilli() + s.ClockOffsetMs
}

func randRange(min, max int) int {
	if max <= min {
		return min
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max-min+1)))
	if err != nil {
		return min
	}
	return min + int(n.Int64())
}

// fragConn режет первый исходящий пакет (TLS ClientHello) сквозь середину SNI на несколько естественных фрагментов.
// После первого Write() работает напрямую с нулевыми накладными расходами.
type fragConn struct {
	net.Conn
	cfg        TLSFragConfig
	serverName string
	done       bool
	mu         sync.Mutex
}

func (f *fragConn) Write(p []byte) (int, error) {
	f.mu.Lock()
	if f.done || !f.cfg.Enabled || len(p) < 40 {
		f.mu.Unlock()
		return f.Conn.Write(p)
	}
	f.done = true
	f.mu.Unlock()

	minInt := f.cfg.IntervalMinMs
	maxInt := f.cfg.IntervalMaxMs
	if minInt <= 0 {
		minInt = 4
	}
	if maxInt < minInt {
		maxInt = minInt + 8
	}

	// Аккуратная 2-сегментная SNI-разрезка: режем ровно 1 раз посередине SNI (2 сегмента вместо 10 мелких),
	// чтобы не создавать сигнатуру агрессивной фрагментации (Zapret/GoodbyeDPI).
	var chunks [][]byte
	if f.serverName != "" {
		if idx := bytes.Index(p, []byte(f.serverName)); idx > 10 && idx+len(f.serverName) < len(p) {
			splitMid := idx + len(f.serverName)/2
			chunks = append(chunks, p[:splitMid], p[splitMid:])
		}
	}

	if len(chunks) == 0 && len(p) > 64 {
		mid := randRange(len(p)/3, (len(p)*2)/3)
		chunks = append(chunks, p[:mid], p[mid:])
	}
	if len(chunks) == 0 {
		chunks = append(chunks, p)
	}

	// Короткая естественная задержка (1–3 мс) между 2 сегментами
	if minInt > 3 {
		minInt = 1
	}
	if maxInt > 4 {
		maxInt = 3
	}
	if maxInt < minInt {
		maxInt = minInt + 1
	}

	written := 0
	for i, c := range chunks {
		n, err := f.Conn.Write(c)
		written += n
		if err != nil {
			return written, err
		}
		if i < len(chunks)-1 {
			time.Sleep(time.Duration(randRange(minInt, maxInt)) * time.Millisecond)
		}
	}
	return written, nil
}

// cdnEndpoint — один CDN-эндпоинт (основной или резервный) со здоровьем:
// счётчики ошибок, cooldown после серийных сбоев и скользящий RTT декоя.
type cdnEndpoint struct {
	base *url.URL

	h2Unsupported atomic.Bool // сервер не анонсировал h2 (запоминаем на эндпоинт)
	errCount      atomic.Int64
	consecFails   atomic.Int64
	okCount       atomic.Int64
	cooldownUntil atomic.Int64 // unix sec
	rttMicros     atomic.Int64 // EMA RTT декоя, мкс
	lastOKAt      atomic.Int64 // unix sec последнего успешного ответа
}

// cooldownFor — нарастающая пауза для эндпоинта с серией сбоев (30с..10мин).
func (ep *cdnEndpoint) cooldownFor() time.Duration {
	n := ep.consecFails.Load()
	if n <= 1 {
		return 30 * time.Second
	}
	d := 30 * time.Second << uint(min64(int64(n-1), 5))
	if d > 10*time.Minute {
		d = 10 * time.Minute
	}
	return d
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

// record — учим здоровье на результате запроса к декою: сетевая ошибка или 5xx —
// сбой (плюс cooldown при серии), любой другой ответ (включая 4xx) — CDN жив.
func (ep *cdnEndpoint) record(err error, code int, rtt time.Duration) {
	took := rtt.Microseconds()
	for {
		cur := ep.rttMicros.Load()
		newVal := cur
		if cur == 0 {
			newVal = took
		} else {
			newVal = (cur*3 + took) / 4
		}
		if ep.rttMicros.CompareAndSwap(cur, newVal) {
			break
		}
	}
	failed := err != nil || code >= 500
	if failed {
		ep.errCount.Add(1)
		ep.consecFails.Add(1)
		ep.cooldownUntil.Store(time.Now().Add(ep.cooldownFor()).Unix())
		return
	}
	ep.okCount.Add(1)
	ep.consecFails.Store(0)
	ep.lastOKAt.Store(time.Now().Unix())
}

func (ep *cdnEndpoint) inCooldown(nowSec int64) bool {
	return nowSec < ep.cooldownUntil.Load()
}

// available — кандидат на переключение: не в cooldown (или самый свежий из живых).
func (ep *cdnEndpoint) available(nowSec int64) bool {
	return !ep.inCooldown(nowSec)
}

type BrowserEngine struct {
	cfg Config

	// fp — согласованный браузерный профиль (VSM v5), фиксируется один раз
	// при создании движка: при random не меняется до конца сессии клиента.
	fp *browserProfileSpec
	// randomizedHello — legacy-режим utlsFingerprint "random" (HelloRandomizedALPN);
	// сохраняет поведение v2–v4 конфигов без browserProfile.
	randomizedHello bool

	// Внешний JSON-пресет камуфляжа (VSM v4); nil = встроенный профиль.
	preset *CamouflagePreset

	// VSM v5: per-origin кэш TLS-сессий (0-RTT resumption, LRU 64)
	// и состояние ECH (ECHConfigList с TTL + кэш отказов).
	tlsCache *tlsSessionCache
	ech      *echState

	// HTTP/3 (QUIC) декой-менеджер; nil = режим отключён.
	h3 *h3Manager

	// Multi-CDN: endpoints[0] — основной baseURL, дальше fallbackBaseUrls.
	// epMu защищает список и активный индекс; parsedBase убран — активный
	// эндпоинт читается атомарно через base().
	epMu      sync.RWMutex
	endpoints []*cdnEndpoint
	active    int

	cachedIPs   map[string]cachedIPEntry
	ipMu        sync.RWMutex
	httpClient  *http.Client
	xhttpClient *http.Client
	dohClient   *http.Client
	rawDialFn   func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (e *BrowserEngine) SetRawDialer(fn func(ctx context.Context, network, addr string) (net.Conn, error)) {
	e.rawDialFn = fn
}

// Close освобождает все idle HTTP/2, HTTP/1.1, DoH и HTTP/3 соединения движка,
// чтобы при переподключениях клиента не текли горутины и файловые дескрипторы.
func (e *BrowserEngine) Close() {
	if e == nil {
		return
	}
	if e.httpClient != nil {
		e.httpClient.CloseIdleConnections()
	}
	if e.xhttpClient != nil {
		e.xhttpClient.CloseIdleConnections()
	}
	if e.dohClient != nil {
		e.dohClient.CloseIdleConnections()
	}
	if e.h3 != nil {
		e.h3.Close()
	}
}

// SupportsH2 сообщает, поддерживает ли текущий CDN HTTP/2 (ALPN h2).
func (e *BrowserEngine) SupportsH2() bool {
	b := e.base()
	return b != nil && b.Scheme == "https" && !e.h2Blocked()
}

// base возвращает URL активного CDN-эндпоинта (потокобезопасно).
func (e *BrowserEngine) base() *url.URL {
	e.epMu.RLock()
	defer e.epMu.RUnlock()
	if len(e.endpoints) == 0 {
		return nil
	}
	return e.endpoints[e.active].base
}

// activeEndpoint возвращает активный эндпоинт (без блокировки — вызывать только
// из методов, уже держащих epMu, либо для приблизительной телеметрии).
func (e *BrowserEngine) activeEndpoint() *cdnEndpoint {
	e.epMu.RLock()
	defer e.epMu.RUnlock()
	if len(e.endpoints) == 0 {
		return nil
	}
	return e.endpoints[e.active]
}

// h2BlockedFor сообщает, помечен ли конкретный CDN baseStr как не-HTTP/2
// (изоляция состояния между старой и новой сессией при смене CDN).
func (e *BrowserEngine) h2BlockedFor(baseStr string) bool {
	if baseStr != "" {
		clean := strings.TrimRight(baseStr, "/")
		e.epMu.RLock()
		for _, ep := range e.endpoints {
			if ep.base != nil && strings.TrimRight(ep.base.String(), "/") == clean {
				blocked := ep.h2Unsupported.Load()
				e.epMu.RUnlock()
				return blocked
			}
		}
		e.epMu.RUnlock()
	}
	return e.h2Blocked()
}

// h2Blocked сообщает, помечен ли активный CDN как не-HTTP/2.
func (e *BrowserEngine) h2Blocked() bool {
	ep := e.activeEndpoint()
	return ep == nil || ep.h2Unsupported.Load()
}

func (e *BrowserEngine) markH2Unsupported() {
	if ep := e.activeEndpoint(); ep != nil {
		ep.h2Unsupported.Store(true)
	}
}

// ActiveCDN — базовый URL активного CDN (телеметрия, логи, тесты).
func (e *BrowserEngine) ActiveCDN() string {
	if b := e.base(); b != nil {
		return b.String()
	}
	return ""
}

// CDNTotal — общее число CDN-эндпоинтов (основной + резервные).
func (e *BrowserEngine) CDNTotal() int {
	e.epMu.RLock()
	defer e.epMu.RUnlock()
	return len(e.endpoints)
}

// SwitchToNextCDN переводит движок на следующий живой CDN (round-robin по
// списку, пропуская эндпоинты в cooldown). При переключении сбрасываются
// кэш IP и прочие кэши активного CDN. Возвращает false, если живых
// альтернатив нет (одиночный CDN или все в cooldown).
func (e *BrowserEngine) SwitchToNextCDN(reason string) bool {
	e.epMu.Lock()
	defer e.epMu.Unlock()
	n := len(e.endpoints)
	if n <= 1 {
		return false
	}
	nowSec := time.Now().Unix()
	for i := 1; i < n; i++ {
		idx := (e.active + i) % n
		if !e.endpoints[idx].available(nowSec) {
			continue
		}
		e.activate(idx)
		return true
	}
	// Все в cooldown — идём на следующий по порядку; очередной успех снимет серию сбоев.
	e.activate((e.active + 1) % n)
	return true
}

type cachedIPEntry struct {
	ip string
	at time.Time
}

// activate переключает активный эндпоинт и сбрасывает кэши, привязанные к старому CDN.
// Вызывается только под epMu (из SwitchToNextCDN).
func (e *BrowserEngine) activate(idx int) {
	e.active = idx
	if idx >= 0 && idx < len(e.endpoints) && e.endpoints[idx].base != nil {
		host := strings.ToLower(e.endpoints[idx].base.Hostname())
		e.ipMu.Lock()
		delete(e.cachedIPs, host)
		e.ipMu.Unlock()
	}
}

// reportCDNHealth — учёт результата запроса к декою на активном CDN.
func (e *BrowserEngine) reportCDNHealth(err error, code int, rtt time.Duration) {
	ep := e.activeEndpoint()
	if ep != nil {
		ep.record(err, code, rtt)
	}
}

// ProbeHealth — лёгкая проба здоровья активного CDN: одиночный decoy GET /
// (эквивалент фонового обновления страницы браузером). Результат учитывается
// в здоровье эндпоинта тем же механизмом, что и обычные запросы.
func (e *BrowserEngine) ProbeHealth(ctx context.Context) error {
	_, code, err := e.doBrowserGET(ctx, "/", "")
	if err != nil {
		return err
	}
	if code == 0 || code >= 500 {
		return fmt.Errorf("cdn probe failed with HTTP status %d", code)
	}
	return nil
}

var errFallbackH1 = errors.New("server negotiated http/1.1")

type fhttp2Adapter struct {
	tr          *fhttp2.Transport
	headerOrder []string // nil = порядок fhttp по умолчанию (chrome133 legacy)
}

func (a *fhttp2Adapter) RoundTrip(req *http.Request) (*http.Response, error) {
	freq, err := fhttp.NewRequestWithContext(req.Context(), req.Method, req.URL.String(), req.Body)
	if err != nil {
		return nil, err
	}
	if req.Host != "" {
		freq.Host = req.Host
	}
	freq.ContentLength = req.ContentLength
	for k, vals := range req.Header {
		cp := make([]string, len(vals))
		copy(cp, vals)
		freq.Header[k] = cp
	}
	if len(a.headerOrder) > 0 {
		freq.Header[fhttp.HeaderOrderKey] = append([]string(nil), a.headerOrder...)
	}
	fresp, err := a.tr.RoundTrip(freq)
	if err != nil {
		return nil, err
	}
	hdr := make(http.Header, len(fresp.Header))
	for k, vals := range fresp.Header {
		cp := make([]string, len(vals))
		copy(cp, vals)
		hdr[k] = cp
	}
	return &http.Response{
		Status:        fresp.Status,
		StatusCode:    fresp.StatusCode,
		Proto:         fresp.Proto,
		ProtoMajor:    fresp.ProtoMajor,
		ProtoMinor:    fresp.ProtoMinor,
		Header:        hdr,
		Body:          fresp.Body,
		ContentLength: fresp.ContentLength,
		Request:       req,
	}, nil
}

func (a *fhttp2Adapter) CloseIdleConnections() {
	if a != nil && a.tr != nil {
		a.tr.CloseIdleConnections()
	}
}

type utlsRoundTripper struct {
	h2                http.RoundTripper
	h1                *http.Transport
	h2Unsupported     func() bool
	markH2Unsupported func()
}

func (rt *utlsRoundTripper) CloseIdleConnections() {
	if rt == nil {
		return
	}
	if ci, ok := rt.h2.(interface{ CloseIdleConnections() }); ok {
		ci.CloseIdleConnections()
	}
	if rt.h1 != nil {
		rt.h1.CloseIdleConnections()
	}
}

func (rt *utlsRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme == "https" && (rt.h2Unsupported == nil || !rt.h2Unsupported()) {
		resp, err := rt.h2.RoundTrip(req)
		if err == nil {
			return resp, nil
		}
		if !errors.Is(err, errFallbackH1) {
			return nil, err
		}
		// Запоминаем, что сервер не анонсирует h2 — все последующие запросы сразу идут по HTTP/1.1 keep-alive.
		if rt.markH2Unsupported != nil {
			rt.markH2Unsupported()
		}
		// Для streaming-тела (io.Pipe) нельзя повторять запрос на h1 после закрытия тела в h2.
		if req.Body != nil && req.GetBody == nil {
			return nil, err
		}
	}
	return rt.h1.RoundTrip(req)
}

func NewBrowserEngine(cfg Config) (*BrowserEngine, error) {
	if cfg.BaseURL == "" {
		return nil, errors.New("baseUrl is required")
	}
	// Профиль браузера фиксируется на всю сессию (random — один случайный из трёх);
	// резолвим ДО копирования конфига в движок, чтобы UA профиля попал в cfg.
	fp := resolveBrowserProfile(cfg.BrowserProfile, cfg.UTLSFingerprint)
	randomizedHello := normalizeProfileName(cfg.BrowserProfile) == "" &&
		func() bool {
			fp := strings.ToLower(strings.TrimSpace(cfg.UTLSFingerprint))
			return fp == "random" || fp == "randomized"
		}()
	if cfg.UserAgent == "" {
		cfg.UserAgent = fp.userAgent
	}
	if cfg.HandshakeTimeoutSec <= 0 {
		cfg.HandshakeTimeoutSec = 45
	}
	if len(cfg.FallbackChannels) == 0 {
		cfg.FallbackChannels = []string{"nix", "strogo", "buster", "bratishkinoff"}
	}

	eng := &BrowserEngine{
		cfg:             cfg,
		fp:              fp,
		randomizedHello: randomizedHello,
	}
	// Пул CDN-эндпоинтов: основной baseURL + резервные fallbackBaseUrls
	// (дубликаты и пустые строки отбрасываются).
	seen := map[string]bool{}
	for _, raw := range append([]string{cfg.BaseURL}, cfg.FallbackBaseURLs...) {
		raw = strings.TrimSpace(strings.TrimRight(raw, "/"))
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("invalid cdn base url %q: %w", raw, err)
		}
		if seen[u.String()] {
			continue
		}
		seen[u.String()] = true
		eng.endpoints = append(eng.endpoints, &cdnEndpoint{base: u})
	}
	if len(eng.endpoints) == 0 {
		return nil, errors.New("baseUrl is required")
	}

	rawH2Tr := &fhttp2.Transport{
		DialTLS: func(network, addr string, _ *butls.Config) (net.Conn, error) {
			dialCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			conn, err := eng.dialHTTPS(dialCtx, network, addr)
			if err != nil {
				return nil, err
			}
			if uc, ok := conn.(*utls.UConn); ok {
				if uc.ConnectionState().NegotiatedProtocol != "h2" {
					_ = uc.Close()
					return nil, errFallbackH1
				}
			}
			return conn, nil
		},
	}
	// Анти-DPI: приводим первые HTTP/2 кадры (SETTINGS + WINDOW_UPDATE) и порядок
	// псевдозаголовков к Akamai-отпечатку выбранного профиля. Для chrome133 — те же
	// значения, что и в v4: 1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p.
	rawH2Tr.Settings = eng.fp.h2Settings
	rawH2Tr.SettingsOrder = eng.fp.h2SettingsOrder
	rawH2Tr.ConnectionFlow = eng.fp.connectionFlow
	rawH2Tr.HeaderTableSize = eng.fp.h2Settings[fhttp2.SettingHeaderTableSize]
	rawH2Tr.InitialWindowSize = eng.fp.h2Settings[fhttp2.SettingInitialWindowSize]
	rawH2Tr.PseudoHeaderOrder = eng.fp.pseudoHeaderOrder
	h2Tr := &fhttp2Adapter{tr: rawH2Tr, headerOrder: eng.fp.headerOrder}

	h1Tr := &http.Transport{
		MaxIdleConns:        16,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 15 * time.Second,
		DialContext:         eng.dialRawTCP,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				host = eng.base().Hostname()
			}
			return eng.dialTLSFront(ctx, host, addr, []string{"http/1.1"})
		},
	}

	jar, _ := cookiejar.New(nil)
	eng.httpClient = &http.Client{
		Transport: &utlsRoundTripper{h2: h2Tr, h1: h1Tr,
			h2Unsupported:     eng.h2Blocked,
			markH2Unsupported: eng.markH2Unsupported,
		},
		Jar:     jar,
		Timeout: time.Duration(cfg.HandshakeTimeoutSec) * time.Second,
	}
	// XHTTP-клиент работает строго поверх h2Tr без общего Timeout и делит CookieJar с браузером-приманкой.
	eng.xhttpClient = &http.Client{
		Transport: h2Tr,
		Jar:       jar,
	}
	dohTr := &http.Transport{
		MaxIdleConns:        4,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 8 * time.Second,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				host = addr
			}
			return eng.dialUTLS(ctx, host, addr, []string{"http/1.1"})
		},
	}
	eng.dohClient = &http.Client{
		Timeout:   4 * time.Second,
		Transport: dohTr,
	}

	// Внешний JSON-пресет камуфляжа: валиден — движок Марковского обхода,
	// бит/отсутствует — мягкий фоллбэк на встроенный профиль.
	eng.preset = LoadPresetForClient(cfg.PresetInline, cfg.PresetFile)

	// VSM v5: per-origin кэш TLS-сессий (0-RTT resumption) и состояние ECH.
	eng.tlsCache = newTLSSessionCache(tlsSessionCacheCapacity)
	if cfg.ECHEnabled {
		eng.ech = &echState{}
	}

	// HTTP/3 (QUIC) декой: менеджер создаётся только при включённом режиме.
	if cfg.HTTP3Decoy {
		eng.h3 = newH3Manager(cfg)
	}
	return eng, nil
}

func (e *BrowserEngine) targetPort() string {
	if p := e.base().Port(); p != "" {
		return p
	}
	if e.base().Scheme == "https" || e.base().Scheme == "wss" {
		return "443"
	}
	return "80"
}

func (e *BrowserEngine) primaryHost() string {
	e.epMu.RLock()
	defer e.epMu.RUnlock()
	if len(e.endpoints) == 0 || e.endpoints[0].base == nil {
		return ""
	}
	return e.endpoints[0].base.Hostname()
}

func (e *BrowserEngine) resolveHostIP(ctx context.Context, host string) string {
	// EdgeIP закреплён только за основным endpoint (endpoints[0]): при failover
	// на резервный CDN нельзя отправлять трафик на IP предыдущего CDN.
	if e.cfg.EdgeIP != "" {
		primary := e.primaryHost()
		if primary == "" || strings.EqualFold(host, primary) {
			return e.cfg.EdgeIP
		}
	}
	if net.ParseIP(host) != nil {
		return host
	}
	key := strings.ToLower(host)
	e.ipMu.RLock()
	entry, ok := e.cachedIPs[key]
	fresh := ok && entry.ip != "" && time.Since(entry.at) < 10*time.Minute
	e.ipMu.RUnlock()
	if fresh {
		return entry.ip
	}

	if e.cfg.DoHServer != "" {
		if ip := e.queryDoH(ctx, host); ip != "" {
			e.ipMu.Lock()
			if e.cachedIPs == nil {
				e.cachedIPs = make(map[string]cachedIPEntry)
			}
			e.cachedIPs[key] = cachedIPEntry{ip: ip, at: time.Now()}
			e.ipMu.Unlock()
			return ip
		}
	}
	if ok && entry.ip != "" {
		return entry.ip
	}
	return host
}

func (e *BrowserEngine) queryDoH(ctx context.Context, domain string) string {
	reqURL := fmt.Sprintf("%s?name=%s&type=A", strings.TrimRight(e.cfg.DoHServer, "/"), url.QueryEscape(domain))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Accept", "application/dns-json")
	req.Header.Set("User-Agent", e.cfg.UserAgent)
	resp, err := e.dohClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()

	var doc struct {
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&doc); err != nil {
		return ""
	}
	for _, ans := range doc.Answer {
		if ans.Type == 1 && net.ParseIP(ans.Data) != nil {
			return ans.Data
		}
	}
	return ""
}

func (e *BrowserEngine) dialRawTCP(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host = e.base().Hostname()
		port = e.targetPort()
	}
	targetIP := e.resolveHostIP(ctx, host)
	resolvedAddr := net.JoinHostPort(targetIP, port)
	if e.rawDialFn != nil {
		return e.rawDialFn(ctx, "tcp", resolvedAddr)
	}
	d := &net.Dialer{Timeout: 12 * time.Second, KeepAlive: 30 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", resolvedAddr)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return conn, nil
}

// ActiveProfileName — имя зафиксированного браузерного профиля (телеметрия/тесты).
func (e *BrowserEngine) ActiveProfileName() string {
	if e.fp == nil {
		return ""
	}
	return e.fp.name
}

func (e *BrowserEngine) dialUTLS(ctx context.Context, serverName string, addr string, alpn []string, opts ...dialOpt) (net.Conn, error) {
	rawConn, err := e.dialRawTCP(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}

	if e.cfg.TLSFragment.Enabled {
		rawConn = &fragConn{Conn: rawConn, cfg: e.cfg.TLSFragment, serverName: serverName}
	}

	uCfg := &utls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: e.cfg.InsecureSkipVerify,
		NextProtos:         alpn,
		// Пустой PSK-ext (полный handshake) скрывается из hello — отпечаток
		// не меняется; при resumption ext инициализируется тикетом.
		OmitEmptyPsk: true,
		// 0-RTT resumption (VSM v5): общий per-origin LRU-кэш сессий движка —
		// повторные конны к тому же origin переиспользуют Session Tickets.
		// PreferSkipResumptionOnNilExtension предотвращает панику uTLS на
		// ClientHelloSpec без явного PreSharedKeyExtension.
		ClientSessionCache:                 e.tlsCache,
		PreferSkipResumptionOnNilExtension: true,
	}
	for _, opt := range opts {
		opt(uCfg)
	}

	helloID := e.fp.helloID
	if e.randomizedHello {
		// Legacy utlsFingerprint "random" (v2–v4): полностью рандомизированный hello.
		helloID = utls.HelloRandomizedALPN
	}
	var uConn *utls.UConn
	if helloID == utls.HelloRandomizedALPN {
		uConn = utls.UClient(rawConn, uCfg, helloID)
	} else {
		spec, err := utls.UTLSIdToSpec(helloID)
		if err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		hasSessionTicket, hasPSK := false, false
		for _, ext := range spec.Extensions {
			if alpnExt, ok := ext.(*utls.ALPNExtension); ok && len(alpn) > 0 {
				alpnExt.AlpnProtocols = alpn
			}
			switch ext.(type) {
			case utls.ISessionTicketExtension:
				hasSessionTicket = true
			case utls.PreSharedKeyExtension:
				hasPSK = true
			}
		}
		// 0-RTT resumption (VSM v5): спеки из UTLSIdToSpec не содержат PSK-ext,
		// и uTLS с PreferSkipResumptionOnNilExtension МОЛЧА пропускает resumption
		// (assertCanSkip в u_session_controller.go) — полные ECDHE-handshake на
		// каждом конне, устойчивый признак не-браузера. Добавляем PSK-ext ПОСЛЕДНИМ
		// (uAssert checkSessionExts: pre_shared_key обязан быть последним ext):
		// пустой PSK опускается в hello только при Config.OmitEmptyPsk=true
		// (session controller ПЕРЕЗАПИСЫВАет флаг ext'а из конфига), а при
		// resumption инициализируется тикетом из кэша.
		// Флаг PreferSkipResumptionOnNilExtension остаётся страховкой от паники.
		if !hasSessionTicket {
			spec.Extensions = append(spec.Extensions, &utls.SessionTicketExtension{})
		}
		if !hasPSK {
			spec.Extensions = append(spec.Extensions, &utls.UtlsPreSharedKeyExtension{})
		}
		uConn = utls.UClient(rawConn, uCfg, utls.HelloCustom)
		if err := uConn.ApplyPreset(&spec); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
	}
	if err := uConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return uConn, nil
}

func (e *BrowserEngine) dialHTTPS(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = e.base().Hostname()
	}
	// ECH-режим (VSM v5): ECHConfigList через DoH + мгновенный plain-фоллбэк.
	return e.dialTLSFront(ctx, host, addr, []string{"h2", "http/1.1"})
}

// maybeDecoyH3 — попытка выполнить GET-декой по QUIC/HTTP3 (режим http3Decoy).
// Возвращает (resp, true) при успехе; (nil, false) — штатный H2-фоллбэк.
// Туннельные запросы (POST/стриминговые GET) H3 не получают — только декой.
func (e *BrowserEngine) maybeDecoyH3(req *http.Request) (*http.Response, bool) {
	if e.h3 == nil || req.Method != http.MethodGet || !e.h3.shouldTry() {
		return nil, false
	}
	resp, err := e.h3.doDecoyH3(req)
	if err != nil {
		// Резка UDP/443 или таймаут handshake: молча идём по H2 — Chrome
		// ведёт себя так же (кэширует запрет h3 в Alt-Svc кэше).
		return nil, false
	}
	return resp, true
}

func (e *BrowserEngine) doBrowserGET(ctx context.Context, path, referer string) ([]byte, int, error) {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	fullURL := e.base().String() + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return nil, 0, err
	}
	lang := e.cfg.Profile.AcceptLanguage
	if lang == "" {
		lang = "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7"
	}
	req.Header.Set("User-Agent", e.cfg.UserAgent)
	req.Header.Set("Accept", e.fp.accept)
	req.Header.Set("Accept-Encoding", e.fp.acceptEncoding)
	req.Header.Set("Accept-Language", lang)
	if e.fp.secCHUA != "" {
		req.Header.Set("Sec-CH-UA", e.fp.secCHUA)
		req.Header.Set("Sec-CH-UA-Mobile", "?0")
		req.Header.Set("Sec-CH-UA-Platform", `"Windows"`)
	}
	if e.fp.sendSecFetch {
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Dest", "empty")
	}
	for k, v := range e.cfg.Profile.CustomHeaders {
		if k != "" && !strings.HasPrefix(strings.ToLower(k), "x-vpn") {
			req.Header.Set(k, v)
		}
	}
	if referer != "" {
		req.Header.Set("Referer", referer)
	}
	e.applyHostHeader(req)
	if h3resp, ok := e.maybeDecoyH3(req); ok {
		defer h3resp.Body.Close()
		body, err := readDecodedBody(h3resp, 4*1024*1024)
		return body, h3resp.StatusCode, err
	}
	resp, derr := e.doDecoy(req)
	if derr != nil {
		return nil, 0, derr
	}
	defer resp.Body.Close()
	body, err := readDecodedBody(resp, 4*1024*1024)
	return body, resp.StatusCode, err
}

// doDecoy выполняет запрос к декою и обновляет здоровье активного CDN:
// сетевая ошибка или 5xx — сбой, любой ответ — CDN доступен.
func (e *BrowserEngine) doDecoy(req *http.Request) (*http.Response, error) {
	start := time.Now()
	resp, err := e.httpClient.Do(req)
	if err != nil {
		e.reportCDNHealth(err, 0, time.Since(start))
		return nil, err
	}
	e.reportCDNHealth(nil, resp.StatusCode, time.Since(start))
	return resp, nil
}

func readDecodedBody(resp *http.Response, limit int64) ([]byte, error) {
	var r io.Reader = resp.Body
	switch strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding"))) {
	case "gzip":
		gr, err := gzip.NewReader(resp.Body)
		if err != nil {
			return nil, err
		}
		defer gr.Close()
		r = gr
	case "br":
		r = brotli.NewReader(resp.Body)
	}
	return io.ReadAll(io.LimitReader(r, limit))
}

func (e *BrowserEngine) doPageNavigate(ctx context.Context, path, referer string) ([]byte, int, error) {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	fullURL := e.base().String() + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return nil, 0, err
	}
	lang := e.cfg.Profile.AcceptLanguage
	if lang == "" {
		lang = "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7"
	}
	req.Header.Set("User-Agent", e.cfg.UserAgent)
	req.Header.Set("Accept", e.fp.htmlAccept)
	req.Header.Set("Accept-Encoding", e.fp.acceptEncoding)
	req.Header.Set("Accept-Language", lang)
	if e.fp.secCHUA != "" {
		req.Header.Set("Sec-CH-UA", e.fp.secCHUA)
		req.Header.Set("Sec-CH-UA-Mobile", "?0")
		req.Header.Set("Sec-CH-UA-Platform", `"Windows"`)
	}
	if e.fp.sendSecFetch {
		if referer == "" {
			req.Header.Set("Sec-Fetch-Site", "none")
		} else {
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("Referer", referer)
		}
		req.Header.Set("Sec-Fetch-Mode", "navigate")
		req.Header.Set("Sec-Fetch-User", "?1")
		req.Header.Set("Sec-Fetch-Dest", "document")
		req.Header.Set("Upgrade-Insecure-Requests", "1")
	} else if referer != "" {
		req.Header.Set("Referer", referer)
	}
	for k, v := range e.cfg.Profile.CustomHeaders {
		if k != "" && !strings.HasPrefix(strings.ToLower(k), "x-vpn") {
			req.Header.Set(k, v)
		}
	}
	// Chrome 133 реагирует на Alt-Svc: h3=:443 — часть навигаций уходит в QUIC.
	if h3resp, ok := e.maybeDecoyH3(req); ok {
		defer h3resp.Body.Close()
		body, err := readDecodedBody(h3resp, 4*1024*1024)
		return body, h3resp.StatusCode, err
	}
	resp, derr := e.doDecoy(req)
	if derr != nil {
		return nil, 0, derr
	}
	defer resp.Body.Close()
	body, err := readDecodedBody(resp, 4*1024*1024)
	return body, resp.StatusCode, err
}

var seqPickCounter atomic.Uint64

func pickPageByStrategy(pages []VisitPage, strategy string) VisitPage {
	if len(pages) == 0 {
		return VisitPage{Path: "/", FetchAssets: true}
	}
	switch strings.ToLower(strategy) {
	case "fixed":
		return pages[0]
	case "sequential":
		idx := int(seqPickCounter.Add(1)-1) % len(pages)
		return pages[idx]
	case "weighted":
		total := 0
		for _, p := range pages {
			w := p.Weight
			if w <= 0 {
				w = 1
			}
			total += w
		}
		r := randRange(1, total)
		acc := 0
		for _, p := range pages {
			w := p.Weight
			if w <= 0 {
				w = 1
			}
			acc += w
			if r <= acc {
				return p
			}
		}
		return pages[0]
	default: // "random"
		return pages[randRange(0, len(pages)-1)]
	}
}

func slugFromPath(p string) string {
	p = strings.Trim(strings.Split(p, "?")[0], "/")
	if p == "" {
		return "home"
	}
	parts := strings.Split(p, "/")
	last := parts[len(parts)-1]
	if len(last) > 32 {
		last = last[:32]
	}
	return last
}

// EmulateVisit имитирует реальный браузерный заход в зависимости от выбранного режима маскировки:
// - "custom": посещает выбранные администратором страницы по стратегии (random/weighted/sequential/fixed) + их ассеты.
// - "auto": заходит на главную любого сайта, сам извлекает реальные ссылки и ассеты из HTML и переходит по ним.
// - "streaming" (default): классический профиль стриминговой платформы.
func (e *BrowserEngine) EmulateVisit(ctx context.Context) (*SessionContext, error) {
	// Внешний JSON-пресет (VSM v4): валидация выполнена при загрузке —
	// битый пресет сюда не доходит (LoadPresetForClient вернул nil).
	// Фиксируем активный CDN ДО начала обхода, чтобы параллельный SwitchToNextCDN
	// не подменил BaseURL у полученного SessionContext.
	startBase := e.ActiveCDN()
	var (
		sess *SessionContext
		err  error
	)
	if p := e.activePreset(); p != nil {
		sess, err = e.emulatePresetWalk(ctx, p)
		if err == nil {
			if sess != nil && sess.BaseURL == "" {
				sess.BaseURL = startBase
			}
			return sess, nil
		}
		// Сайт-приманка недоступна на текущем шаге пресета — это не «битый
		// пресет», а сетевая проблема; пробуем встроенный профиль для живости.
		log.Printf("[vsm-camo] обход по пресету не удался (%v) — fallback на встроенный профиль", err)
	}
	mode := strings.ToLower(strings.TrimSpace(e.cfg.Profile.Mode))
	switch mode {
	case "custom":
		sess, err = e.emulateCustomSite(ctx)
	case "auto":
		sess, err = e.emulateAutoSite(ctx)
	default:
		sess, err = e.emulateStreamingSite(ctx)
	}
	if err == nil && sess != nil && sess.BaseURL == "" {
		sess.BaseURL = startBase
	}
	return sess, err
}

func (e *BrowserEngine) emulateCustomSite(ctx context.Context) (*SessionContext, error) {
	base := e.base().String()
	prof := e.cfg.Profile
	maxAssets := prof.MaxAssetsPerPage
	if maxAssets <= 0 {
		maxAssets = 3
	}

	chosen := pickPageByStrategy(prof.LandingPages, prof.SelectionStrategy)
	if chosen.Path == "" {
		chosen.Path = "/"
	}

	body, _, err := e.doPageNavigate(ctx, chosen.Path, "")
	if err != nil {
		return nil, fmt.Errorf("decoy site unreachable on %s: %w", chosen.Path, err)
	}

	sess := &SessionContext{
		Channel:      slugFromPath(chosen.Path),
		VisitedPage:  chosen.Path,
		ServerTimeMs: time.Now().UnixMilli(),
		Referer:      base + chosen.Path,
	}

	_, discoveredAssets := ExtractSiteLinks(string(body), e.base())
	allAssets := append([]string{}, prof.AssetPaths...)
	allAssets = append(allAssets, discoveredAssets...)
	sess.SegmentURLs = allAssets
	if len(allAssets) > 0 {
		sess.ThumbURL = allAssets[0]
	}

	if chosen.FetchAssets || len(prof.AssetPaths) > 0 {
		limit := maxAssets
		if limit > len(allAssets) {
			limit = len(allAssets)
		}
		for i := 0; i < limit; i++ {
			SleepJitter(ctx, 40, 140)
			_, _, _ = e.doBrowserGET(ctx, allAssets[i], sess.Referer)
		}
	}

	if chosen.DelayMinMs > 0 || chosen.DelayMaxMs > 0 {
		minD := chosen.DelayMinMs
		maxD := chosen.DelayMaxMs
		if maxD < minD {
			maxD = minD
		}
		SleepJitter(ctx, minD, maxD)
	} else {
		// Естественная пауза рендера страницы и запуска JS перед открытием WebSocket (анти-DPI)
		SleepJitter(ctx, 800, 2100)
	}
	return sess, nil
}

func (e *BrowserEngine) emulateAutoSite(ctx context.Context) (*SessionContext, error) {
	base := e.base().String()
	prof := e.cfg.Profile
	maxLinks := prof.MaxAutoLinks
	if maxLinks <= 0 {
		maxLinks = 2
	}
	maxAssets := prof.MaxAssetsPerPage
	if maxAssets <= 0 {
		maxAssets = 3
	}

	startPath := "/"
	if len(prof.LandingPages) > 0 {
		startPath = pickPageByStrategy(prof.LandingPages, prof.SelectionStrategy).Path
		if startPath == "" {
			startPath = "/"
		}
	}

	body, _, err := e.doPageNavigate(ctx, startPath, "")
	if err != nil {
		return nil, fmt.Errorf("decoy site unreachable on %s: %w", startPath, err)
	}

	pages, assets := ExtractSiteLinks(string(body), e.base())
	referer := base + startPath

	// Загружаем несколько реальных CSS/JS/IMG с главной с естественным разбросом браузера
	assetLimit := maxAssets
	if assetLimit > len(assets) {
		assetLimit = len(assets)
	}
	for i := 0; i < assetLimit; i++ {
		SleepJitter(ctx, 40, 140)
		_, _, _ = e.doBrowserGET(ctx, assets[i], referer)
	}

	// Выбираем внутренние страницы по стратегии и переходим на них с человеческой паузой (1.1–2.8 с)
	var candidates []VisitPage
	for _, p := range pages {
		if p != startPath {
			candidates = append(candidates, VisitPage{Path: p})
		}
	}
	lastPage := startPath
	for i := 0; i < maxLinks && len(candidates) > 0; i++ {
		next := pickPageByStrategy(candidates, prof.SelectionStrategy)
		SleepJitter(ctx, 1100, 2800)
		pBody, _, pErr := e.doPageNavigate(ctx, next.Path, referer)
		if pErr == nil {
			lastPage = next.Path
			referer = base + next.Path
			_, moreAssets := ExtractSiteLinks(string(pBody), e.base())
			assets = append(assets, moreAssets...)
			if len(moreAssets) > 0 {
				SleepJitter(ctx, 45, 160)
				_, _, _ = e.doBrowserGET(ctx, moreAssets[0], referer)
			}
		}
		// Удаляем посещённую страницу из кандидатов
		filtered := candidates[:0]
		for _, c := range candidates {
			if c.Path != next.Path {
				filtered = append(filtered, c)
			}
		}
		candidates = filtered
	}
	// Пауза на загрузку и инициализацию JS страницы перед открытием WebSocket
	SleepJitter(ctx, 450, 1100)

	sess := &SessionContext{
		Channel:      slugFromPath(lastPage),
		VisitedPage:  lastPage,
		ServerTimeMs: time.Now().UnixMilli(),
		Referer:      referer,
		SegmentURLs:  assets,
	}
	if len(assets) > 0 {
		sess.ThumbURL = assets[0]
	}
	return sess, nil
}

func shuffleStrings(items []string) {
	for i := len(items) - 1; i > 0; i-- {
		j := randRange(0, i)
		items[i], items[j] = items[j], items[i]
	}
}

func (e *BrowserEngine) emulateStreamingSite(ctx context.Context) (*SessionContext, error) {
	base := e.base().String()
	sess := &SessionContext{
		Channel:      e.cfg.FallbackChannels[randRange(0, len(e.cfg.FallbackChannels)-1)],
		ServerTimeMs: time.Now().UnixMilli(),
	}

	// 1. Главная страница (как настоящая навигация браузера) + случайный набор статики (имитация кэша браузера)
	_, _, err := e.doPageNavigate(ctx, "/", "")
	if err != nil {
		return nil, fmt.Errorf("site unreachable on /: %w", err)
	}

	homeAssets := []string{"/css/style.css", "/js/app.js", "/favicon.svg", "/live/categories"}
	shuffleStrings(homeAssets)
	takeHome := randRange(1, 3)
	for i := 0; i < takeHome; i++ {
		SleepJitter(ctx, 40, 170)
		_, _, _ = e.doBrowserGET(ctx, homeAssets[i], base+"/")
	}

	// 2. Каталог стримов — выбираем случайный живой канал
	SleepJitter(ctx, 50, 160)
	catBody, code, err := e.doBrowserGET(ctx, "/live/catalog", base+"/")
	if err == nil && code == 200 {
		var cat struct {
			Streams []struct {
				Login string `json:"login"`
				Live  bool   `json:"live"`
			} `json:"streams"`
		}
		if json.Unmarshal(catBody, &cat) == nil {
			var liveList []string
			for _, s := range cat.Streams {
				if s.Live && s.Login != "" {
					liveList = append(liveList, s.Login)
				}
			}
			if len(liveList) > 0 {
				sess.Channel = liveList[randRange(0, len(liveList)-1)]
			} else if len(cat.Streams) > 0 {
				sess.Channel = cat.Streams[randRange(0, len(cat.Streams)-1)].Login
			}
		}
	}

	// Человеческая пауза просмотра каталога перед кликом по стриму (0.9–2.2 с)
	SleepJitter(ctx, 900, 2200)

	watchURL := fmt.Sprintf("/watch.html?channel=%s", url.QueryEscape(sess.Channel))
	sess.Referer = base + watchURL
	sess.ThumbURL = fmt.Sprintf("/media/thumb/%s.jpg", url.PathEscape(sess.Channel))

	// 3. Страница просмотра + случайный поднабор и порядок вспомогательных запросов
	// (ломает детерминированный вектор длин TLS AppData на старте сессии)
	_, _, _ = e.doPageNavigate(ctx, watchURL, base+"/")

	watchExtras := []struct {
		path string
		ref  string
	}{
		{"/account/me", sess.Referer},
		{"/live/emotes/" + url.PathEscape(sess.Channel), sess.Referer},
		{fmt.Sprintf("%s?t=%d", sess.ThumbURL, randRange(10000, 99999)), base + "/"},
		{"/js/player.js", sess.Referer},
	}
	for i := len(watchExtras) - 1; i > 0; i-- {
		j := randRange(0, i)
		watchExtras[i], watchExtras[j] = watchExtras[j], watchExtras[i]
	}
	takeWatch := randRange(1, len(watchExtras))
	for i := 0; i < takeWatch; i++ {
		SleepJitter(ctx, 35, 160)
		_, _, _ = e.doBrowserGET(ctx, watchExtras[i].path, watchExtras[i].ref)
	}

	SleepJitter(ctx, 40, 140)
	chBody, code, err := e.doBrowserGET(ctx, "/live/channel/"+url.PathEscape(sess.Channel), sess.Referer)
	if err == nil && code == 200 {
		var meta struct {
			Relay struct {
				HLSUrl     string `json:"hlsUrl"`
				ServerTime int64  `json:"serverTime"`
			} `json:"relay"`
		}
		if json.Unmarshal(chBody, &meta) == nil {
			if meta.Relay.ServerTime > 0 {
				sess.ServerTimeMs = meta.Relay.ServerTime
				sess.ClockOffsetMs = meta.Relay.ServerTime - time.Now().UnixMilli()
			}
			if meta.Relay.HLSUrl != "" {
				// 4. Подтягиваем master -> 1 variant -> собираем реальные сегментные URL для фонового кэш-прогрева
				mBody, mCode, _ := e.doBrowserGET(ctx, meta.Relay.HLSUrl, sess.Referer)
				if mCode == 200 {
					var variants []string
					for _, line := range strings.Split(string(mBody), "\n") {
						line = strings.TrimSpace(line)
						if strings.HasPrefix(line, "/live/hls/variant/") {
							variants = append(variants, line)
						}
					}
					if len(variants) > 0 {
						chosenVar := variants[len(variants)-1]
						vBody, vCode, _ := e.doBrowserGET(ctx, chosenVar, sess.Referer)
						if vCode == 200 {
							for _, line := range strings.Split(string(vBody), "\n") {
								line = strings.TrimSpace(line)
								if strings.HasPrefix(line, "/live/hls/stream/") {
									sess.SegmentURLs = append(sess.SegmentURLs, line)
								}
							}
							// С вероятностью 50% подгружаем 1 случайный реальный .ts сегмент до поднятия туннеля
							if len(sess.SegmentURLs) > 0 && randRange(0, 1) == 1 {
								SleepJitter(ctx, 60, 180)
								_, _, _ = e.doBrowserGET(ctx, sess.SegmentURLs[randRange(0, len(sess.SegmentURLs)-1)], sess.Referer)
							}
						}
					}
				}
			}
		}
	}

	// Пауза на инициализацию видеоплеера и JS-чата перед открытием туннеля (0.45–1.15 с)
	SleepJitter(ctx, 450, 1150)
	return sess, nil
}

// DialWSS открывает WebSocket к /live/chat/<channel> с uTLS Chrome и строго браузерными заголовками (0 кастомных X-*).
func (e *BrowserEngine) DialWSS(ctx context.Context, sess *SessionContext) (*websocket.Conn, error) {
	scheme := "wss"
	if e.base().Scheme == "http" {
		scheme = "ws"
	}
	wsPath := strings.TrimSpace(e.cfg.Profile.WSPath)
	if wsPath == "" {
		wsPath = "/live/chat/" + url.PathEscape(sess.Channel)
	} else {
		slug := sess.Channel
		if slug == "" {
			slug = "general"
		}
		wsPath = strings.ReplaceAll(wsPath, "{channel}", url.PathEscape(slug))
		wsPath = strings.ReplaceAll(wsPath, "{item}", url.PathEscape(slug))
		if !strings.HasPrefix(wsPath, "/") {
			wsPath = "/" + wsPath
		}
	}
	wsURL := fmt.Sprintf("%s://%s%s", scheme, e.base().Host, wsPath)

	dialer := websocket.Dialer{
		HandshakeTimeout: 20 * time.Second,
		ReadBufferSize:   128 * 1024,
		WriteBufferSize:  128 * 1024,
		WriteBufferPool:  &wsWriteBufPool,
		NetDialContext: func(c context.Context, network, addr string) (net.Conn, error) {
			return e.dialRawTCP(c, network, addr)
		},
		NetDialTLSContext: func(c context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				host = e.base().Hostname()
			}
			// Chrome WebSocket Upgrade всегда использует ALPN http/1.1 поверх TLS;
			// TLS-слот общий с браузером — тоже через ECH-обёртку (dialTLSFront).
			return e.dialTLSFront(c, host, addr, []string{"http/1.1"})
		},
	}

	hdr := http.Header{}
	hdr.Set("User-Agent", e.cfg.UserAgent)
	hdr.Set("Origin", e.base().String())
	hdr.Set("Accept-Language", "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7")
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("Pragma", "no-cache")

	conn, resp, err := dialer.DialContext(ctx, wsURL, hdr)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// DialXHTTP открывает двунаправленный HTTP/2 XHTTP-поток на путь видео-сегмента
// (/live/hls/stream/{channel}/chunk-{seq}.ts) поверх того же Chrome uTLS HTTP/2 соединения.
func (e *BrowserEngine) DialXHTTP(ctx context.Context, sess *SessionContext, body io.Reader) (*http.Response, error) {
	if e.base().Scheme != "https" || e.h2Blocked() {
		return nil, errFallbackH1
	}
	xPath := strings.TrimSpace(e.cfg.Profile.XHTTPPath)
	slug := "general"
	if sess != nil && sess.Channel != "" {
		slug = sess.Channel
	}
	seq := fmt.Sprintf("%d", randRange(1000, 99999))
	if xPath == "" {
		xPath = "/live/hls/stream/" + url.PathEscape(slug) + "/chunk-" + seq + ".ts"
	} else {
		xPath = strings.ReplaceAll(xPath, "{channel}", url.PathEscape(slug))
		xPath = strings.ReplaceAll(xPath, "{item}", url.PathEscape(slug))
		xPath = strings.ReplaceAll(xPath, "{seq}", seq)
		if !strings.HasPrefix(xPath, "/") {
			xPath = "/" + xPath
		}
	}
	targetURL := e.base().String() + xPath

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", e.cfg.UserAgent)
	req.Header.Set("Origin", e.originFor())
	if sess != nil && sess.Referer != "" {
		req.Header.Set("Referer", sess.Referer)
	} else {
		req.Header.Set("Referer", e.base().String()+"/")
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", e.fp.acceptEncoding)
	req.Header.Set("Accept-Language", "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7")
	req.Header.Set("Cache-Control", "no-cache")
	if e.fp.secCHUA != "" {
		req.Header.Set("Sec-CH-UA", e.fp.secCHUA)
		req.Header.Set("Sec-CH-UA-Mobile", "?0")
		req.Header.Set("Sec-CH-UA-Platform", `"Windows"`)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Dest", "empty")
	}
	for k, v := range e.cfg.Profile.CustomHeaders {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}
	e.applyHostHeader(req)

	resp, err := e.xhttpClient.Do(req)
	if err != nil {
		if errors.Is(err, errFallbackH1) {
			e.markH2Unsupported()
		}
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("xhttp rejected (status=%d proto=%s)", resp.StatusCode, resp.Proto)
	}
	return resp, nil
}

// baseFor возвращает URL, зафиксированный за сессией (если задан), иначе текущий e.base().
// Это не даёт фоновому failover/visit-refresh переключить URL под уже работающей сессией.
func (e *BrowserEngine) baseFor(sess *SessionContext) string {
	if sess != nil && sess.BaseURL != "" {
		return strings.TrimRight(sess.BaseURL, "/")
	}
	if b := e.base(); b != nil {
		return b.String()
	}
	return ""
}

// PacketPOST отправляет один uplink-пакет POST /{channel}/{sid}/{seq}.ts?a={ack}
// с телом wire (уже зашифрованным). Серию независимых POST буферизирующие CDN
// обрабатывают как обычную загрузку видео-сегментов.
func (e *BrowserEngine) PacketPOST(ctx context.Context, sess *SessionContext, sidHex string, seq uint64, ack uint64, wire []byte) error {
	baseStr := e.baseFor(sess)
	if !strings.HasPrefix(baseStr, "https://") || e.h2BlockedFor(baseStr) {
		return errFallbackH1
	}
	if sess == nil {
		sess = &SessionContext{Channel: "general"}
	}
	slug := sess.Channel
	if slug == "" {
		slug = "general"
	}
	targetURL := fmt.Sprintf("%s/live/hls/stream/%s/%s/%d.ts?a=%d",
		baseStr, url.PathEscape(slug), sidHex, seq, ack)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(wire))
	if err != nil {
		return err
	}
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(wire)), nil }
	req.ContentLength = int64(len(wire))
	req.Header.Set("User-Agent", e.cfg.UserAgent)
	req.Header.Set("Origin", e.originFor())
	req.Header.Set("Referer", e.refererFor(sess))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", e.fp.acceptEncoding)
	req.Header.Set("Accept-Language", "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7")
	req.Header.Set("Cache-Control", "no-cache")
	if e.fp.secCHUA != "" {
		req.Header.Set("Sec-CH-UA", e.fp.secCHUA)
		req.Header.Set("Sec-CH-UA-Mobile", "?0")
		req.Header.Set("Sec-CH-UA-Platform", `"Windows"`)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Dest", "empty")
	}
	for k, v := range e.cfg.Profile.CustomHeaders {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}
	e.applyHostHeader(req)

	resp, err := e.xhttpClient.Do(req)
	if err != nil {
		if errors.Is(err, errFallbackH1) {
			e.markH2Unsupported()
		}
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("packet POST rejected (status=%d proto=%s)", resp.StatusCode, resp.Proto)
	}
	return nil
}

// PacketGET открывает длинный downlink-GET /{channel}/{sid}.ts?o={offset}&k={token}
// (Content-Type видео-сегмента). Ответ читается стримингово: сервер сам закрывает
// GET через 75–90 c, а клиент всегда может переоткрыть его с offset (Zero-Drop).
func (e *BrowserEngine) PacketGET(ctx context.Context, sess *SessionContext, sidHex string, offset uint64, token string) (*http.Response, error) {
	baseStr := e.baseFor(sess)
	if !strings.HasPrefix(baseStr, "https://") || e.h2BlockedFor(baseStr) {
		return nil, errFallbackH1
	}
	if sess == nil {
		sess = &SessionContext{Channel: "general"}
	}
	slug := sess.Channel
	if slug == "" {
		slug = "general"
	}
	targetURL := fmt.Sprintf("%s/live/hls/stream/%s/%s.ts?o=%d&k=%s&r=%d",
		baseStr, url.PathEscape(slug), sidHex, offset, url.QueryEscape(token), randRange(100000, 999999))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", e.cfg.UserAgent)
	req.Header.Set("Origin", e.originFor())
	req.Header.Set("Referer", e.refererFor(sess))
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", e.fp.acceptEncoding)
	req.Header.Set("Accept-Language", "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7")
	req.Header.Set("Cache-Control", "no-cache")
	if e.fp.secCHUA != "" {
		req.Header.Set("Sec-CH-UA", e.fp.secCHUA)
		req.Header.Set("Sec-CH-UA-Mobile", "?0")
		req.Header.Set("Sec-CH-UA-Platform", `"Windows"`)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Dest", "empty")
	}
	for k, v := range e.cfg.Profile.CustomHeaders {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}
	e.applyHostHeader(req)

	// Строго h2-клиент без общего Timeout: GET живёт 75–90 c.
	resp, err := e.xhttpClient.Do(req)
	if err != nil {
		if errors.Is(err, errFallbackH1) {
			e.markH2Unsupported()
		}
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("packet GET rejected (status=%d proto=%s)", resp.StatusCode, resp.Proto)
	}
	return resp, nil
}

// refererFor возвращает безопасный Referer для запросов туннеля.
func (e *BrowserEngine) refererFor(sess *SessionContext) string {
	if sess != nil && sess.Referer != "" {
		return sess.Referer
	}
	return e.baseFor(sess) + "/"
}

// originFor — Origin, согласованный с Host-заголовком: при domain fronting
// браузер видит фронтовый домен, а не SNI-домен CDN.
func (e *BrowserEngine) originFor() string {
	if e.cfg.HostHeader != "" {
		scheme := "https"
		if e.base() != nil && e.base().Scheme == "http" {
			scheme = "http"
		}
		return scheme + "://" + e.cfg.HostHeader
	}
	return e.base().String()
}

// applyHostHeader — domain fronting (VSM v5): TLS SNI всегда на CDN-домене
// (BaseURL), а HTTP Host/:authority — на hostHeader. Пустой hostHeader — no-op.
func (e *BrowserEngine) applyHostHeader(req *http.Request) {
	if h := strings.TrimSpace(e.cfg.HostHeader); h != "" {
		req.Host = h
	}
}

// RunEcoCache фоново догружает превью и .ts сегменты в рамках заданного % бюджета от VPN-трафика.
func (e *BrowserEngine) RunEcoCache(ctx context.Context, getSess func() *SessionContext, vpnBytes *atomic.Int64) {
	if !e.cfg.EcoCache.Enabled {
		return
	}
	minSec := e.cfg.EcoCache.MinIntervalSec
	maxSec := e.cfg.EcoCache.MaxIntervalSec
	if minSec < 15 {
		minSec = 35
	}
	if maxSec <= minSec {
		maxSec = minSec + 60
	}
	maxPct := e.cfg.EcoCache.MaxRatioPct
	if maxPct <= 0 {
		maxPct = 3.0
	}

	var decoyBytes int64
	for {
		wait := time.Duration(randRange(minSec, maxSec)) * time.Second
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}

		sess := getSess()
		if sess == nil {
			continue
		}

		totalVpn := vpnBytes.Load()
		budgetBytes := int64(float64(totalVpn)*(maxPct/100.0)) + 256*1024
		if decoyBytes >= budgetBytes {
			continue
		}

		// Чередуем лёгкую превьюшку (~30KB) и редкий реальный 360p/480p .ts чанк (~200KB)
		targetPath := sess.ThumbURL
		if len(sess.SegmentURLs) > 0 && randRange(0, 2) == 0 {
			targetPath = sess.SegmentURLs[randRange(0, len(sess.SegmentURLs)-1)]
		}
		if targetPath == "" {
			continue
		}
		reqCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		body, code, err := e.doBrowserGET(reqCtx, targetPath, sess.Referer)
		cancel()
		if err == nil && code == 200 {
			decoyBytes += int64(len(body))
		}
	}
}

// MakeRandomDelay делает джиттер при старте/реконнекте, чтобы уйти от жёстких периодов.
func SleepJitter(ctx context.Context, minMs, maxMs int) bool {
	d := time.Duration(randRange(minMs, maxMs)) * time.Millisecond
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

var wsWriteBufPool = sync.Pool{}

// Sanity check TLS config type usage
var _ = tls.Client
