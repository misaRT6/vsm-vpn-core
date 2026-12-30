package panel

import (
	"bytes"
	"context"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/skip2/go-qrcode"

	"vsm-core/pkg/camouflage"
	"vsm-core/pkg/proto"
	"vsm-core/pkg/vsm"
)

//go:embed web/*
var webFS embed.FS

const cookieName = "vsm_panel_session"

type Panel struct {
	edge       *vsm.EdgeServer
	configPath string
	mu         sync.Mutex
	diskMu     sync.Mutex
	saveTimer  *time.Timer
	sessionKey []byte
	limiter    *loginLimiter
	basePath   string
	staticFS   http.Handler

	// V4: WAL-хранилище пользователей (O(1) мутации на 60k+) и хуки
	// горячей перезагрузки TLS/конфига (main подключает реализацию).
	wal      *WALStore
	certMgr  *DynamicCertManager
	reloader func() error

	// V5: аудит, кластер, алерты, бэкапы, двухфазная активация 2FA.
	audit             *AuditLog
	cluster           *ClusterSync
	alerter           *Alerter
	backups           *BackupManager
	pendingTOTPSecret string
}

// New создаёт контроллер веб-панели управления VSM (3x-ui style).
func New(edge *vsm.EdgeServer, configPath string) (*Panel, error) {
	cfg := edge.Config()
	basePath := strings.TrimRight(strings.TrimSpace(cfg.Panel.BasePath), "/")
	if basePath != "" && !strings.HasPrefix(basePath, "/") {
		basePath = "/" + basePath
	}

	secKeyHex := strings.TrimSpace(cfg.Panel.SessionKey)
	if secKeyHex == "" {
		secKeyHex = GenerateRandomHex(32)
		cfg.Panel.SessionKey = secKeyHex
		_ = edge.UpdateConfig(cfg)
	}

	// Если учётка не задана — создаём дефолтную admin / admin (рекомендуется сменить в Settings)
	if cfg.Panel.Username == "" {
		cfg.Panel.Username = "admin"
	}
	if cfg.Panel.PasswordHash == "" {
		h, err := HashPassword("admin")
		if err != nil {
			return nil, err
		}
		cfg.Panel.PasswordHash = h
		_ = edge.UpdateConfig(cfg)
	}

	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		return nil, err
	}

	p := &Panel{
		edge:       edge,
		configPath: configPath,
		sessionKey: []byte(secKeyHex),
		limiter:    newLoginLimiter(),
		basePath:   basePath,
		staticFS:   http.FileServer(http.FS(sub)),
	}

	// V4: WAL поверх базового списка пользователей. Операции в WAL
	// реплеятся поверх cfg.Users — восстановленный список применяется
	// к edge до старта приёма трафика.
	wal, users, err := OpenWALStore(configPath, cfg.Users)
	if err != nil {
		return nil, fmt.Errorf("wal init: %w", err)
	}
	p.wal = wal
	if wal.OpsCount() > 0 || len(users) != len(cfg.Users) {
		cfg.Users = users
		if err := edge.UpdateConfig(cfg); err != nil {
			_ = wal.Close()
			return nil, fmt.Errorf("wal replay: %w", err)
		}
	}

	// Периодический сброс накопленного трафика в WAL (пакетная операция).
	go p.runTrafficFlusher()

	// V5: аудит, кластер, алерты, зашифрованные бэкапы.
	audit, aerr := NewAuditLog(configPath)
	if aerr != nil {
		return nil, aerr
	}
	p.audit = audit
	if configPath != "" {
		_ = edge.SetDeviceStorePath(configPath + ".devices.json")
	}
	p.applyPanelRuntimeConfigLocked(cfg)
	return p, nil
}

// SetCertManager подключает менеджер динамических TLS-сертификатов (hot-reload).
func (p *Panel) SetCertManager(m *DynamicCertManager) {
	p.mu.Lock()
	p.certMgr = m
	p.mu.Unlock()
}

// SetReloader подключает полный цикл перезагрузки (конфиг с диска + TLS).
// Вызывается из POST /api/reload и SIGHUP-обработчика.
func (p *Panel) SetReloader(fn func() error) {
	p.mu.Lock()
	p.reloader = fn
	p.mu.Unlock()
}

// runTrafficFlusher раз в 60 с пишет накопленный трафик в WAL одной пакетной операцией.
func (p *Panel) runTrafficFlusher() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		snapshot := p.edge.UserStatsSnapshot()
		if len(snapshot) == 0 {
			continue
		}
		traffic := make(map[string]int64, len(snapshot))
		for name, st := range snapshot {
			traffic[name] = st.BytesUp + st.BytesDown
		}
		if err := p.wal.FlushTraffic(traffic); IsCompactionNeeded(err) {
			_ = p.writeConfigToDisk(p.edge.Config())
			_ = p.wal.TruncateWAL()
		}
	}
}

// commitUser — O(1) мутация пользователя: edge-реестр + WAL (без перезаписи server.json).
func (p *Panel) commitUser(u proto.UserConfig) error {
	if err := p.edge.UpsertUserHot(u); err != nil {
		return err
	}
	err := p.wal.UpdateUser(u)
	if IsCompactionNeeded(err) {
		if werr := p.writeConfigToDisk(p.edge.Config()); werr != nil {
			return werr
		}
		return p.wal.TruncateWAL()
	}
	return err
}

// removeUser — O(1) удаление: edge-реестр + WAL.
func (p *Panel) removeUser(name string) error {
	p.edge.DeleteUserHot(name)
	err := p.wal.DeleteUser(name)
	if IsCompactionNeeded(err) {
		if werr := p.writeConfigToDisk(p.edge.Config()); werr != nil {
			return werr
		}
		return p.wal.TruncateWAL()
	}
	return err
}

func (p *Panel) Handler() http.Handler {
	mux := http.NewServeMux()
	// Публичный эндпоинт подписки (Base64 vsm:// ссылка для Sherme VPN Windows & Android)
	mux.HandleFunc("/sub/", p.handleSubscription)

	// Prometheus-телеметрия (VSM v4): cookie панели или Bearer metricsToken.
	mux.HandleFunc("/metrics", p.handleMetrics)

	// Авторизация панели
	mux.HandleFunc("/api/login", p.handleLogin)
	mux.HandleFunc("/api/logout", p.handleLogout)
	mux.HandleFunc("/api/me", p.requireAuth(p.handleMe))

	// V4: горячая перезагрузка конфига+TLS и генерация PQ-ключей
	mux.HandleFunc("/api/reload", p.requireAuth(p.handleReload))
	mux.HandleFunc("/api/pq/generate", p.requireAuth(p.handlePQGenerate))

	// Телеметрия и живые сессии (Kick)
	mux.HandleFunc("/api/stats", p.requireAuth(p.handleStats))
	mux.HandleFunc("/api/sessions", p.requireAuth(p.handleSessions))
	mux.HandleFunc("/api/sessions/", p.requireAuth(p.handleSessionByID))

	// Пользователи (CRUD + bulk + reset-all + export + reset + config/QR)
	mux.HandleFunc("/api/users", p.requireAuth(p.handleUsers))
	mux.HandleFunc("/api/users/bulk", p.requireAuth(p.handleUsersBulk))
	mux.HandleFunc("/api/users/reset-all", p.requireAuth(p.handleUsersResetAll))
	mux.HandleFunc("/api/users/export-uris", p.requireAuth(p.handleUsersExportURIs))
	mux.HandleFunc("/api/users/", p.requireAuth(p.handleUserByName))

	// Camouflage Studio (универсальная маскировка под любой сайт + live probe)
	mux.HandleFunc("/api/camouflage", p.requireAuth(p.handleCamouflage))
	mux.HandleFunc("/api/camouflage/probe", p.requireAuth(p.handleCamouflageProbe))

	// Протокол, Yamux, Anti-DPI & Client Defaults
	mux.HandleFunc("/api/transport", p.requireAuth(p.handleTransport))

	// Настройки сервера, ACL, Anti-Probe & TLS
	mux.HandleFunc("/api/settings", p.requireAuth(p.handleSettings))
	mux.HandleFunc("/api/tls/info", p.requireAuth(p.handleTLSInfo))
	mux.HandleFunc("/api/tls/generate", p.requireAuth(p.handleTLSGenerate))

	// Живые логи
	mux.HandleFunc("/api/logs", p.requireAuth(p.handleLogs))

	// Бэкап/восстановление и смена пароля
	mux.HandleFunc("/api/backup", p.requireAuth(p.handleBackup))
	mux.HandleFunc("/api/credentials", p.requireAuth(p.handleCredentials))

	// V5: кластерный sync, аудит, бэкап/now, TOTP-настройки.
	p.registerV5Routes(mux)

	// Статика SPA
	mux.Handle("/", p.staticFS)

	if p.basePath != "" {
		return http.StripPrefix(p.basePath, mux)
	}
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func reqIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (p *Panel) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ck, err := r.Cookie(cookieName)
		if err != nil || ck.Value == "" {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		p.mu.Lock()
		key := p.sessionKey
		p.mu.Unlock()
		if _, ok := verifySessionToken(ck.Value, key); !ok {
			writeErr(w, http.StatusUnauthorized, "session expired")
			return
		}
		next(w, r)
	}
}

// SaveState синхронно сохраняет текущее состояние конфига и накопленного трафика на диск (для graceful shutdown).
func (p *Panel) SaveState() error {
	p.mu.Lock()
	if p.saveTimer != nil {
		p.saveTimer.Stop()
		p.saveTimer = nil
	}
	cfg := p.edge.Config()
	p.mu.Unlock()
	snapshot := p.edge.UserStatsSnapshot()
	traffic := make(map[string]int64, len(snapshot))
	for name, st := range snapshot {
		traffic[name] = st.BytesUp + st.BytesDown
	}
	_ = p.wal.FlushTraffic(traffic)
	_ = p.wal.Sync()
	if err := p.writeConfigToDisk(cfg); err != nil {
		return err
	}
	return p.wal.TruncateWAL()
}

func (p *Panel) writeConfigToDisk(cfg vsm.ServerConfig) error {
	if p.configPath == "" {
		return nil
	}
	// Подтягиваем актуальный накопленный трафик пользователей
	stats := p.edge.UserStatsSnapshot()
	for i := range cfg.Users {
		if st, ok := stats[cfg.Users[i].Name]; ok {
			cfg.Users[i].TrafficUsedBytes = st.BytesUp + st.BytesDown
		}
	}
	var (
		raw []byte
		err error
	)
	// При >1000 пользователях пишем компактный JSON (в 3 раза быстрее и на 40% меньше размер файла)
	if len(cfg.Users) > 1000 {
		raw, err = json.Marshal(cfg)
	} else {
		raw, err = json.MarshalIndent(cfg, "", "  ")
	}
	if err != nil {
		return err
	}
	p.diskMu.Lock()
	defer p.diskMu.Unlock()
	tmp := p.configPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, p.configPath); err != nil {
		return err
	}
	// Полная запись содержит всё состояние WAL (edge-конфиг обновляется и
	// инкрементально, и в UpdateConfig) — WAL можно обнулять.
	_ = p.wal.TruncateWAL()
	return nil
}

func (p *Panel) saveConfigLocked(cfg vsm.ServerConfig) error {
	// Сохраняем текущий накопленный трафик пользователей в конфиг при обновлении
	stats := p.edge.UserStatsSnapshot()
	for i := range cfg.Users {
		if st, ok := stats[cfg.Users[i].Name]; ok {
			cfg.Users[i].TrafficUsedBytes = st.BytesUp + st.BytesDown
		}
	}
	if err := p.edge.UpdateConfig(cfg); err != nil {
		return err
	}
	if p.configPath == "" {
		return nil
	}
	// При большом реестре (>1000 юзеров) сбрасываем конфиг на диск асинхронно с debounce 1.5с,
	// чтобы API панели не фризилось на каждом изменении.
	if len(cfg.Users) > 1000 {
		if p.saveTimer != nil {
			p.saveTimer.Stop()
		}
		p.saveTimer = time.AfterFunc(1500*time.Millisecond, func() {
			if err := p.writeConfigToDisk(p.edge.Config()); err != nil {
				p.edge.AddLog("ERROR", "PANEL", "127.0.0.1", "system", fmt.Sprintf("Deferred config save failed: %v", err))
			}
		})
		return nil
	}
	return p.writeConfigToDisk(cfg)
}

func (p *Panel) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ip := reqIP(r)
	if p.limiter.IsBlocked(ip) {
		p.edge.AddLog("SEC", "PANEL", ip, "", "Blocked panel login attempt (brute-force lockout)")
		writeErr(w, http.StatusTooManyRequests, "too many failed attempts, try again in 5 minutes")
		return
	}

	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTP     string `json:"totp"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	cfg := p.edge.Config()
	if body.Username != cfg.Panel.Username || !VerifyPassword(body.Password, cfg.Panel.PasswordHash) {
		p.limiter.RecordFail(ip)
		p.edge.AddLog("SEC", "PANEL", ip, body.Username, "Failed panel login")
		_ = p.audit.Record(body.Username, "login_fail", "", ip, "bad credentials")
		writeErr(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	// V5: 2FA TOTP (опционально) — после проверки пароля, окно ±1 шаг.
	if cfg.Panel.TOTPEnabled && cfg.Panel.TOTPSecret != "" {
		if !VerifyTOTP(cfg.Panel.TOTPSecret, body.TOTP, time.Now()) {
			p.limiter.RecordFail(ip)
			_ = p.audit.Record(body.Username, "login_fail", "", ip, "invalid TOTP code")
			writeErr(w, http.StatusUnauthorized, "invalid or missing TOTP code")
			return
		}
	}

	p.limiter.RecordSuccess(ip)
	p.mu.Lock()
	key := p.sessionKey
	p.mu.Unlock()
	tok := signSessionToken(body.Username, key, time.Now().Add(sessionTTL).Unix())
	isHTTPS := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
	p.edge.AddLog("INFO", "PANEL", ip, body.Username, "Admin signed in")
	_ = p.audit.Record(body.Username, "login", "", ip, "panel login")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": body.Username})
}

func (p *Panel) handleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *Panel) handleMe(w http.ResponseWriter, r *http.Request) {
	cfg := p.edge.Config()
	writeJSON(w, http.StatusOK, map[string]any{
		"username":     cfg.Panel.Username,
		"publicDomain": cfg.PublicDomain,
		"listenAddr":   cfg.ListenAddr,
	})
}

func (p *Panel) handleStats(w http.ResponseWriter, r *http.Request) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	cfg := p.edge.Config()
	tel := p.edge.Telemetry()

	enabledUsers := 0
	for _, u := range cfg.Users {
		if u.Enabled == nil || *u.Enabled {
			enabledUsers++
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"telemetry": tel,
		"system": map[string]any{
			"os":           runtime.GOOS,
			"arch":         runtime.GOARCH,
			"goVersion":    runtime.Version(),
			"cpuCores":     runtime.NumCPU(),
			"goroutines":   runtime.NumGoroutine(),
			"memAllocMB":   float64(ms.Alloc) / (1024 * 1024),
			"memSysMB":     float64(ms.Sys) / (1024 * 1024),
			"totalUsers":   len(cfg.Users),
			"enabledUsers": enabledUsers,
			"decoyTarget":  cfg.RelayUpstream,
			"wsPathPrefix": cfg.WSPathPrefix,
			"camoMode":     defaultStr(cfg.Camouflage.Mode, "streaming"),
		},
	})
}

func defaultStr(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

func htmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
	return r.Replace(s)
}

func (p *Panel) buildUserVSMURI(cfg vsm.ServerConfig, u proto.UserConfig, r *http.Request) string {
	hostPort := strings.TrimSpace(cfg.PublicDomain)
	if hostPort == "" {
		if r != nil && r.Host != "" {
			h, _, err := net.SplitHostPort(r.Host)
			if err == nil {
				hostPort = h
			} else {
				hostPort = r.Host
			}
		} else {
			hostPort = "your-domain.com"
		}
		_, listenPort, err := net.SplitHostPort(cfg.ListenAddr)
		if err == nil && listenPort != "" && listenPort != "443" {
			hostPort = net.JoinHostPort(hostPort, listenPort)
		} else {
			hostPort = net.JoinHostPort(hostPort, "443")
		}
	} else if !strings.Contains(hostPort, ":") {
		hostPort = net.JoinHostPort(hostPort, "443")
	}

	sniHost, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		sniHost = hostPort
	}

	q := url.Values{}
	q.Set("pub", cfg.ServerPubHex)
	q.Set("sni", sniHost)
	cd := cfg.ClientDefaults
	// Транспорт и режим XHTTP — параметры Multi-CDN развёртывания.
	if tr := strings.TrimSpace(cd.Transport); tr != "" {
		q.Set("transport", tr)
	}
	if xm := strings.TrimSpace(cd.XHTTPMode); xm != "" {
		q.Set("xhttpMode", xm)
	}
	if len(cd.FallbackBaseURLs) > 0 {
		q.Set("cdn", strings.Join(cd.FallbackBaseURLs, ","))
	}
	// PQ-гибридный handshake: экспортируем &pq= только если PQ включён
	// в clientDefaults (тумблер в панели). Выключение тумблера реально убирает
	// 1580-байтный ключ из vsm:// URI.
	if pqPub := strings.TrimSpace(cd.PQPublicKey); pqPub != "" {
		q.Set("pq", pqPub)
	}
	if sp := strings.TrimSpace(cd.ShaperProfile); sp != "" && sp != "balanced" {
		q.Set("shaper", sp)
	}
	if cfg.WSPathPrefix != "" && cfg.WSPathPrefix != "/live/chat/" {
		q.Set("wsPath", cfg.WSPathPrefix)
	}
	// V4: HTTP/3 decoy экспортируется в URI. Локальный путь серверного
	// CamouflagePresetFile в vsm:// НЕ утекает — само содержимое пресета
	// встраивается в client.json (camouflagePresetInline).
	if cd.H3Decoy {
		q.Set("h3", "1")
	}
	// V5: новые параметры — старые клиенты их игнорируют (обратная совместимость).
	if bp := strings.TrimSpace(cd.BrowserProfile); bp != "" && bp != "chrome133" {
		q.Set("browserProfile", bp)
	}
	if cd.ECHEnabled {
		q.Set("ech", "1")
	}
	// Domain fronting: &host=... — фронтовый Host/:authority (SNI остаётся на CDN).
	if hh := strings.TrimSpace(cd.HostHeader); hh != "" {
		q.Set("host", hh)
	}
	if cd.MtuHint > 0 && cd.MtuHint != 1380 {
		q.Set("mtu", strconv.Itoa(cd.MtuHint))
	}
	if cd.BackgroundChaff {
		q.Set("chaff", "1")
	}
	if cfg.Camouflage.Mode != "" && cfg.Camouflage.Mode != "streaming" {
		q.Set("camoMode", cfg.Camouflage.Mode)
	}
	if cfg.Camouflage.SelectionStrategy != "" {
		q.Set("strategy", cfg.Camouflage.SelectionStrategy)
	}
	return fmt.Sprintf("vsm://%s@%s?%s#%s", u.PSKHex, hostPort, q.Encode(), url.PathEscape("VSM-"+u.Name))
}

func (p *Panel) buildUserClientJSON(cfg vsm.ServerConfig, u proto.UserConfig, r *http.Request) vsm.ClientConfig {
	host := strings.TrimSpace(cfg.PublicDomain)
	if host == "" {
		if r != nil && r.Host != "" {
			if h, _, err := net.SplitHostPort(r.Host); err == nil {
				host = h
			} else {
				host = r.Host
			}
		} else {
			host = "your-domain.com"
		}
	}
	baseURL := host
	if !strings.HasPrefix(baseURL, "http://") && !strings.HasPrefix(baseURL, "https://") {
		baseURL = "https://" + baseURL
	}
	prof := cfg.Camouflage
	if prof.WSPath == "" && cfg.WSPathPrefix != "" {
		prof.WSPath = cfg.WSPathPrefix
	}
	if prof.XHTTPPath == "" {
		if cfg.XHTTPPathPrefix != "" {
			prof.XHTTPPath = strings.TrimRight(cfg.XHTTPPathPrefix, "/") + "/{channel}/chunk-{seq}.ts"
		} else {
			prof.XHTTPPath = "/live/hls/stream/{channel}/chunk-{seq}.ts"
		}
	}
	cd := cfg.ClientDefaults
	poolSize := cd.PoolSize
	if poolSize <= 0 {
		poolSize = 6
	}
	rotMin := cd.RotationMinutes
	if rotMin <= 0 {
		rotMin = 45
	}
	doh := cd.DoHServer
	if doh == "" {
		doh = "https://1.1.1.1/dns-query"
	}
	frag := cd.TLSFragment
	if frag.LengthMin <= 0 {
		frag = camouflage.TLSFragConfig{Enabled: true, LengthMin: 120, LengthMax: 220, IntervalMinMs: 1, IntervalMaxMs: 3}
	}
	eco := cd.EcoCache
	if eco.MinIntervalSec <= 0 {
		eco = camouflage.EcoCacheConfig{Enabled: true, MinIntervalSec: 35, MaxIntervalSec: 95, MaxRatioPct: 3.0}
	}
	// Сервер сам читает внешний JSON-пресет и встраивает его содержимое в
	// client.json (camouflagePresetInline), чтобы клиенту не передавался
	// бесполезный и приватный локальный путь файловой системы сервера.
	var presetInline string
	if pf := strings.TrimSpace(cd.CamouflagePresetFile); pf != "" {
		if raw, rerr := os.ReadFile(pf); rerr == nil && len(raw) > 0 && len(raw) <= 256*1024 {
			var compact bytes.Buffer
			if json.Compact(&compact, raw) == nil {
				presetInline = compact.String()
			} else {
				presetInline = strings.TrimSpace(string(raw))
			}
		}
	}
	return vsm.ClientConfig{
		SocksListen:     "127.0.0.1:10808",
		HTTPListen:      "127.0.0.1:10809",
		PoolSize:        poolSize,
		ServerPubHex:    cfg.ServerPubHex,
		UserPSKHex:      u.PSKHex,
		RotationMinutes: rotMin,
		Transport:       defaultStr(cd.Transport, "xhttp"),
		XHTTPMode:       defaultStr(cd.XHTTPMode, "stream-one"),
		PQPublicKey:     cd.PQPublicKey,
		ShaperProfile:   defaultStr(cd.ShaperProfile, "balanced"),
		// V5: браузерный профиль, ECH, domain fronting, MTU-хинт и chaff.
		BrowserProfile:  cd.BrowserProfile,
		HostHeader:      strings.TrimSpace(cd.HostHeader),
		MtuHint:         cd.MtuHint,
		BackgroundChaff: cd.BackgroundChaff,
		// V4: пресет камуфляжа отдаётся инлайном (без утечки пути сервера) + HTTP/3 decoy.
		CamouflagePresetInline: presetInline,
		H3Decoy:                cd.H3Decoy,
		Camouflage: camouflage.Config{
			BaseURL:              baseURL,
			FallbackBaseURLs:     cd.FallbackBaseURLs,
			PacketDownlinkMaxSec: packetDownlinkMaxSecFor(cd.XHTTPMode, cfg.Transport.PacketDownlinkMaxSec),
			EdgeIP:               cd.EdgeIP,
			DoHServer:            doh,
			HandshakeTimeoutSec:  35,
			UserAgent:            userAgentFor(cd),
			UTLSFingerprint:      defaultStr(cd.UTLSFingerprint, "chrome"),
			BrowserProfile:       cd.BrowserProfile,
			ECHEnabled:           cd.ECHEnabled,
			HostHeader:           strings.TrimSpace(cd.HostHeader),
			FallbackChannels:     []string{"general", "live", "news"},
			TLSFragment:          frag,
			EcoCache:             eco,
			Profile:              prof,
		},
	}
}

// userAgentFor — UA, согласованный с отпечатком: при заданном browserProfile —
// UA профиля, иначе legacy DefaultUAForFingerprint (v4 поведение).
func userAgentFor(cd vsm.ClientProfileDefaults) string {
	if ua := camouflage.DefaultUAForBrowserProfile(cd.BrowserProfile); ua != "" {
		return ua
	}
	return camouflage.DefaultUAForFingerprint(cd.UTLSFingerprint)
}

// packetDownlinkMaxSecFor — интервал ротации GET под выбранный режим:
// для packet-up берёт настройку из панели (по умолчанию 55 c под 60s origin timeout РФ CDN).
func packetDownlinkMaxSecFor(xhttpMode string, configured int) int {
	if strings.EqualFold(strings.TrimSpace(xhttpMode), "packet-up") {
		if configured >= 15 && configured <= 120 {
			return configured
		}
		return 55
	}
	return 0
}

// encodeQRDataURL кодирует строку в пиксель-перфект PNG QR-код (data URL).
// Отрицательный размер в go-qrcode задаёт целое число пикселей на модуль,
// поэтому QR никогда не превращается в размытую кашу и не падает на длинных URI.
func encodeQRDataURL(content string, lowECC bool) string {
	level := qrcode.Medium
	modulePx := -6
	if lowECC || len(content) > 250 {
		level = qrcode.Low
		modulePx = -4
	}
	if len(content) > 900 {
		modulePx = -3
	}
	q, err := qrcode.New(content, level)
	if err != nil {
		return ""
	}
	pngBytes, err := q.PNG(modulePx)
	if err != nil {
		return ""
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBytes)
}

func (p *Panel) handleUsers(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := p.edge.Config()
		stats := p.edge.UserStatsSnapshot()
		type userRow struct {
			proto.UserConfig
			ActiveSessions int64  `json:"activeSessions"`
			BytesUp        int64  `json:"bytesUp"`
			BytesDown      int64  `json:"bytesDown"`
			LastSeen       int64  `json:"lastSeen"`
			LastIP         string `json:"lastIp"`
			VSMURI         string `json:"vsmUri"`
			SubPath        string `json:"subPath"`
		}
		rows := make([]userRow, 0, len(cfg.Users))
		for _, u := range cfg.Users {
			st := stats[u.Name]
			if u.Enabled == nil {
				u.Enabled = proto.BoolPtr(true)
			}
			subPath := ""
			if u.SubToken != "" {
				subPath = p.basePath + "/sub/" + u.SubToken
			}
			rows = append(rows, userRow{
				UserConfig:     u,
				ActiveSessions: st.ActiveSessions,
				BytesUp:        st.BytesUp,
				BytesDown:      st.BytesDown,
				LastSeen:       st.LastSeen,
				LastIP:         st.LastIP,
				VSMURI:         p.buildUserVSMURI(cfg, u, r),
				SubPath:        subPath,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"users": rows})

	case http.MethodPost:
		var req proto.UserConfig
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid json")
			return
		}
		req.Name = strings.TrimSpace(req.Name)
		if req.Name == "" || strings.ContainsAny(req.Name, "/\\?&# ") {
			writeErr(w, http.StatusBadRequest, "invalid client name (no spaces or slashes)")
			return
		}
		if req.PSKHex == "" {
			psk, err := proto.GenerateUserPSKHex()
			if err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
			req.PSKHex = psk
		}
		if req.SubToken == "" {
			req.SubToken = GenerateRandomHex(16)
		}
		if req.Enabled == nil {
			req.Enabled = proto.BoolPtr(true)
		}

		// V4 WAL-путь: O(1) мутация (реестр + одна JSONL-строка), без
		// перезаписи server.json на 60k юзерах.
		p.mu.Lock()
		defer p.mu.Unlock()
		if err := p.commitUser(req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		p.edge.AddLog("INFO", "PANEL", reqIP(r), req.Name, "Created VPN client")
		_ = p.audit.Record(cfgUsername(p), "user_add", req.Name, reqIP(r), "")
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "user": req})
		// V5: master пушит дельту на edge-узлы (если кластер включён).
		p.pushClusterDelta([]proto.UserConfig{req}, nil)

	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (p *Panel) handleUserByName(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/users/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeErr(w, http.StatusBadRequest, "missing username")
		return
	}
	name, _ := url.PathUnescape(parts[0])
	action := ""
	if len(parts) > 1 {
		action = parts[1]
	}

	// V5 анти-слив: сброс привязок устройств (HWID) пользователя.
	if action == "devices" && len(parts) > 2 && parts[2] == "reset" && r.Method == http.MethodPost {
		p.edge.ResetDevices(name)
		_ = p.audit.Record(cfgUsername(p), "devices_reset", name, reqIP(r), "")
		p.edge.AddLog("WARN", "PANEL", reqIP(r), name, "Reset device (HWID) bindings")
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}

	// V5 анти-слив: список привязанных устройств (карточка клиента).
	if action == "devices" && r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{
			"devices": p.edge.BoundDevices(name),
		})
		return
	}

	if action == "reset" && r.Method == http.MethodPost {
		p.mu.Lock()
		defer p.mu.Unlock()
		cfg := p.edge.Config()
		found := false
		for i := range cfg.Users {
			if cfg.Users[i].Name == name {
				cfg.Users[i].TrafficUsedBytes = 0
				found = true
				break
			}
		}
		if !found {
			writeErr(w, http.StatusNotFound, "user not found")
			return
		}
		p.edge.ResetUserTraffic(name)
		_ = p.saveConfigLocked(cfg)
		p.edge.AddLog("INFO", "PANEL", reqIP(r), name, "Reset client traffic counters")
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}

	if action == "config" && r.Method == http.MethodGet {
		cfg := p.edge.Config()
		for _, u := range cfg.Users {
			if u.Name == name {
				vsmURI := p.buildUserVSMURI(cfg, u, r)
				subPath := p.basePath + "/sub/" + u.SubToken
				scheme := "http"
				if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
					scheme = "https"
				}
				subHost := r.Host
				// Если админ открыл панель через localhost/127.0.0.1, но в настройках
				// задан публичный домен или LAN IP — подставляем его в QR подписки,
				// чтобы телефон по Wi-Fi/интернету реально достучался до /sub/.
				if h, port, herr := net.SplitHostPort(subHost); herr == nil && (h == "127.0.0.1" || strings.EqualFold(h, "localhost") || h == "::1") {
					if pub := strings.TrimSpace(cfg.PublicDomain); pub != "" {
						pubHost := pub
						if ph, _, perr := net.SplitHostPort(pub); perr == nil {
							pubHost = ph
						}
						if pubHost != "" && pubHost != "127.0.0.1" && !strings.EqualFold(pubHost, "localhost") {
							subHost = net.JoinHostPort(pubHost, port)
						}
					}
				}
				subURL := fmt.Sprintf("%s://%s%s", scheme, subHost, subPath)
				writeJSON(w, http.StatusOK, map[string]any{
					"vsmUri":       vsmURI,
					"qrDataUrl":    encodeQRDataURL(vsmURI, len(vsmURI) > 250),
					"qrSubDataUrl": encodeQRDataURL(subURL, false),
					"subUrl":       subURL,
					"clientJson":   p.buildUserClientJSON(cfg, u, r),
					"subPath":      subPath,
				})
				return
			}
		}
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	cfg := p.edge.Config()
	idx := -1
	for i, u := range cfg.Users {
		if u.Name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}

	switch r.Method {
	case http.MethodPut:
		var req proto.UserConfig
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid json")
			return
		}
		existing := cfg.Users[idx]
		oldName := existing.Name
		if req.Name != "" {
			newName := strings.TrimSpace(req.Name)
			if newName == "" || strings.ContainsAny(newName, "/\\?&# ") {
				writeErr(w, http.StatusBadRequest, "invalid client name (no spaces or slashes)")
				return
			}
			existing.Name = newName
		}
		if req.PSKHex != "" {
			existing.PSKHex = req.PSKHex
		}
		if req.Enabled != nil {
			existing.Enabled = req.Enabled
		}
		existing.TrafficLimitBytes = req.TrafficLimitBytes
		existing.ExpiresAt = req.ExpiresAt
		existing.MaxSessions = req.MaxSessions
		existing.Note = req.Note
		if existing.SubToken == "" {
			existing.SubToken = GenerateRandomHex(16)
		}
		cfg.Users[idx] = existing
		if oldName != existing.Name {
			p.edge.RenameUserStats(oldName, existing.Name)
		}
		// V4 WAL-путь: O(1) мутация (реестр + одна JSONL-строка).
		if err := p.commitUser(existing); err != nil {
			if oldName != existing.Name {
				p.edge.RenameUserStats(existing.Name, oldName)
			}
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		p.edge.AddLog("INFO", "PANEL", reqIP(r), existing.Name, "Updated VPN client")
		_ = p.audit.Record(cfgUsername(p), "user_update", existing.Name, reqIP(r), "")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": existing})
		// V5: master пушит дельту на edge-узлы.
		p.pushClusterDelta([]proto.UserConfig{existing}, nil)

	case http.MethodDelete:
		// V4 WAL-путь: O(1) удаление + мгновенный kick сессий.
		if err := p.removeUser(name); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		p.edge.AddLog("WARN", "PANEL", reqIP(r), name, "Deleted VPN client")
		_ = p.audit.Record(cfgUsername(p), "user_delete", name, reqIP(r), "")
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		// V5: master пушит удаление на edge-узлы.
		p.pushClusterDelta(nil, []string{name})

	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (p *Panel) handleCamouflage(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := p.edge.Config()
		writeJSON(w, http.StatusOK, map[string]any{
			"relayUpstream": cfg.RelayUpstream,
			"wsPathPrefix":  cfg.WSPathPrefix,
			"profile":       cfg.Camouflage,
		})

	case http.MethodPut:
		var req struct {
			RelayUpstream string                 `json:"relayUpstream"`
			WSPathPrefix  string                 `json:"wsPathPrefix"`
			Profile       camouflage.SiteProfile `json:"profile"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid json")
			return
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		cfg := p.edge.Config()
		if strings.TrimSpace(req.RelayUpstream) != "" {
			cfg.RelayUpstream = strings.TrimSpace(req.RelayUpstream)
		}
		if strings.TrimSpace(req.WSPathPrefix) != "" {
			cfg.WSPathPrefix = strings.TrimSpace(req.WSPathPrefix)
		}
		cfg.Camouflage = req.Profile
		if cfg.Camouflage.WSPath == "" {
			cfg.Camouflage.WSPath = cfg.WSPathPrefix
		}
		if err := p.saveConfigLocked(cfg); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		p.edge.AddLog("INFO", "PANEL", reqIP(r), "", fmt.Sprintf("Updated camouflage profile (mode=%s, decoy=%s, ws=%s)", cfg.Camouflage.Mode, cfg.RelayUpstream, cfg.WSPathPrefix))
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})

	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (p *Panel) handleCamouflageProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		TargetURL          string `json:"targetUrl"`
		InsecureSkipVerify bool   `json:"insecureSkipVerify"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	res, err := camouflage.ProbeDecoySite(ctx, req.TargetURL, req.InsecureSkipVerify)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (p *Panel) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := p.edge.Config()
		writeJSON(w, http.StatusOK, map[string]any{
			"listenAddr":      cfg.ListenAddr,
			"publicDomain":    cfg.PublicDomain,
			"serverPubHex":    cfg.ServerPubHex,
			"allowPrivate":    cfg.AllowPrivate,
			"blockedDomains":  cfg.BlockedDomains,
			"blockedCidrs":    cfg.BlockedCIDRs,
			"blockedPorts":    cfg.BlockedPorts,
			"rateLimitPerMin": cfg.RateLimitPerMin,
			"tlsCertFile":     cfg.TLSCertFile,
			"tlsKeyFile":      cfg.TLSKeyFile,
			"panelListenAddr": cfg.Panel.ListenAddr,
			"panelBasePath":   cfg.Panel.BasePath,
			// V4: пресет камуфляжа и токен /metrics.
			"camouflagePresetFile": cfg.ClientDefaults.CamouflagePresetFile,
			"metricsToken":         cfg.Panel.MetricsToken,
			// V5: AdBlock, анти-слив, outbound-правила, кластер, вебхуки, бэкапы, 2FA.
			// Секреты не возвращаются — только флаги «задан».
			"adblockEnabled":      cfg.AdblockEnabled,
			"adblockListFile":     cfg.AdblockListFile,
			"maxUniqueIPs":        cfg.MaxUniqueIPs,
			"maxDevices":          cfg.MaxDevices,
			"outboundRules":       cfg.OutboundRules,
			"clusterRole":         cfg.Panel.ClusterRole,
			"clusterPeers":        cfg.Panel.ClusterPeers,
			"clusterSecretSet":    cfg.Panel.ClusterSecret != "",
			"alertWebhooks":       cfg.Panel.AlertWebhooks,
			"backupIntervalHours": cfg.Panel.BackupIntervalHours,
			"backupPassphraseSet": cfg.Panel.BackupPassphrase != "",
			"totpEnabled":         cfg.Panel.TOTPEnabled,
		})

	case http.MethodPut:
		var req struct {
			PublicDomain    string   `json:"publicDomain"`
			AllowPrivate    bool     `json:"allowPrivate"`
			BlockedDomains  []string `json:"blockedDomains"`
			BlockedCIDRs    []string `json:"blockedCidrs"`
			BlockedPorts    []uint16 `json:"blockedPorts"`
			RateLimitPerMin int      `json:"rateLimitPerMin"`
			TLSCertFile     string   `json:"tlsCertFile"`
			TLSKeyFile      string   `json:"tlsKeyFile"`
			// V4: пресет камуфляжа и токен /metrics.
			CamouflagePresetFile string `json:"camouflagePresetFile"`
			MetricsToken         string `json:"metricsToken"`
			// V5: AdBlock, анти-слив, outbound-правила, кластер, вебхуки, бэкапы.
			AdblockEnabled      bool               `json:"adblockEnabled"`
			AdblockListFile     string             `json:"adblockListFile"`
			MaxUniqueIPs        int                `json:"maxUniqueIPs"`
			MaxDevices          int                `json:"maxDevices"`
			OutboundRules       []vsm.OutboundRule `json:"outboundRules"`
			ClusterRole         string             `json:"clusterRole"`
			ClusterSecret       string             `json:"clusterSecret"`
			ClusterPeers        []string           `json:"clusterPeers"`
			AlertWebhooks       []vsm.AlertWebhook `json:"alertWebhooks"`
			BackupIntervalHours int                `json:"backupIntervalHours"`
			BackupPassphrase    string             `json:"backupPassphrase"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid json")
			return
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		cfg := p.edge.Config()
		cfg.PublicDomain = strings.TrimSpace(req.PublicDomain)
		cfg.AllowPrivate = req.AllowPrivate
		cfg.BlockedDomains = req.BlockedDomains
		cfg.BlockedCIDRs = req.BlockedCIDRs
		cfg.BlockedPorts = req.BlockedPorts
		if req.RateLimitPerMin > 0 {
			cfg.RateLimitPerMin = req.RateLimitPerMin
		}
		cfg.TLSCertFile = strings.TrimSpace(req.TLSCertFile)
		cfg.TLSKeyFile = strings.TrimSpace(req.TLSKeyFile)
		cfg.ClientDefaults.CamouflagePresetFile = strings.TrimSpace(req.CamouflagePresetFile)
		cfg.Panel.MetricsToken = strings.TrimSpace(req.MetricsToken)
		// V5: AdBlock, анти-слив, outbound-правила, кластер, вебхуки, бэкапы.
		cfg.AdblockEnabled = req.AdblockEnabled
		cfg.AdblockListFile = strings.TrimSpace(req.AdblockListFile)
		cfg.MaxUniqueIPs = req.MaxUniqueIPs
		cfg.MaxDevices = req.MaxDevices
		cfg.OutboundRules = req.OutboundRules
		cfg.Panel.ClusterRole = strings.TrimSpace(req.ClusterRole)
		if s := strings.TrimSpace(req.ClusterSecret); s != "" {
			cfg.Panel.ClusterSecret = s // write-only: пустое значение не затирает старый секрет
		}
		cfg.Panel.ClusterPeers = req.ClusterPeers
		cfg.Panel.AlertWebhooks = req.AlertWebhooks
		cfg.Panel.BackupIntervalHours = req.BackupIntervalHours
		if s := strings.TrimSpace(req.BackupPassphrase); s != "" {
			cfg.Panel.BackupPassphrase = s // write-only: не возвращается и не затирается пустотой
		}
		if err := p.saveConfigLocked(cfg); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		// V5: пересоздаём рантайм-менеджеры под новые настройки (hot-reapply):
		// старые cluster/alerter/backups держат устаревшие роль/каналы/расписание.
		p.applyPanelRuntimeConfigLocked(cfg)
		p.edge.AddLog("INFO", "PANEL", reqIP(r), "", "Updated server security & routing settings")
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})

	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (p *Panel) handleSessions(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"sessions": p.edge.ActiveSessionsList(),
	})
}

func (p *Panel) handleSessionByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	id := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/api/sessions/"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "missing session id")
		return
	}
	if !p.edge.KickSession(id) {
		writeErr(w, http.StatusNotFound, "session not found")
		return
	}
	_ = p.audit.Record(cfgUsername(p), "kick", id, reqIP(r), "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// applyPanelRuntimeConfigLocked — (пере)создание cluster/alerter/backups под
// конфиг. Вызывается из New и из PUT /api/settings (hot-reapply), всегда под
// p.mu: заменяемые менеджеры останавливаются, чтобы не осталось двух циклов
// бэкапа или кластера со старыми настройками.
func (p *Panel) applyPanelRuntimeConfigLocked(cfg vsm.ServerConfig) {
	p.cluster = NewClusterSync(ClusterRole(cfg.Panel.ClusterRole), cfg.Panel.ClusterSecret, cfg.Panel.ClusterPeers)
	p.alerter = NewAlerter(cfg.Panel.AlertWebhooks)
	p.backups.Stop()
	p.backups = NewBackupManager(p.configPath, cfg.Panel.BackupPassphrase, cfg.Panel.BackupIntervalHours, cfg.Panel.BackupTargets)
	if p.backups.Enabled() {
		go p.backups.RunScheduler(func() vsm.ServerConfig { return p.edge.Config() })
	}
}

// pushClusterDelta — master пушит дельту пользователей на edge-узлы (фоном,
// сбой узла — алерт, но API панели не блокируется).
func (p *Panel) pushClusterDelta(users []proto.UserConfig, deleted []string) {
	if p.cluster == nil || p.cluster.Role() != ClusterMaster {
		return
	}
	d := &ClusterDelta{Users: users, Deleted: deleted}
	go func() {
		_, failed := p.cluster.PushDelta(d)
		if len(failed) > 0 {
			_ = p.audit.Record("cluster", "cluster_sync_fail", strings.Join(failed, ","), "", "edge nodes did not accept delta")
			p.alerter.Send("cluster_sync_fail", "VSM: cluster sync failed",
				"Edge nodes did not accept delta: "+strings.Join(failed, ", "))
		}
	}()
}

func (p *Panel) handleUsersBulk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Prefix            string `json:"prefix"`
		Count             int    `json:"count"`
		TrafficLimitBytes int64  `json:"traffic_limit_bytes"`
		ExpiresAt         int64  `json:"expires_at"`
		MaxSessions       int    `json:"max_sessions"`
		Note              string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Prefix = strings.TrimSpace(req.Prefix)
	if req.Prefix == "" {
		req.Prefix = "user"
	}
	if req.Count < 1 || req.Count > 100 {
		writeErr(w, http.StatusBadRequest, "count must be 1..100")
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	cfg := p.edge.Config()
	existing := make(map[string]bool, len(cfg.Users))
	for _, u := range cfg.Users {
		existing[u.Name] = true
	}

	created := 0
	for i := 1; created < req.Count && i < 10000; i++ {
		name := fmt.Sprintf("%s_%d", req.Prefix, i)
		if existing[name] {
			continue
		}
		psk, err := proto.GenerateUserPSKHex()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		cfg.Users = append(cfg.Users, proto.UserConfig{
			Name:              name,
			PSKHex:            psk,
			Enabled:           proto.BoolPtr(true),
			TrafficLimitBytes: req.TrafficLimitBytes,
			ExpiresAt:         req.ExpiresAt,
			MaxSessions:       req.MaxSessions,
			Note:              req.Note,
			SubToken:          GenerateRandomHex(16),
		})
		existing[name] = true
		created++
	}
	// V4 WAL-путь: каждая мутация O(1) (одна JSONL-строка), без перезаписи server.json.
	for _, u := range cfg.Users[len(cfg.Users)-created:] {
		u := u
		if err := p.commitUser(u); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	p.edge.AddLog("INFO", "PANEL", reqIP(r), "", fmt.Sprintf("Bulk created %d VPN clients (prefix=%s)", created, req.Prefix))
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "created": created})
}

func (p *Panel) handleUsersResetAll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.edge.ResetAllTraffic()
	cfg := p.edge.Config()
	for i := range cfg.Users {
		cfg.Users[i].TrafficUsedBytes = 0
	}
	_ = p.saveConfigLocked(cfg)
	p.edge.AddLog("WARN", "PANEL", reqIP(r), "", "Reset traffic counters for ALL clients")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *Panel) handleUsersExportURIs(w http.ResponseWriter, r *http.Request) {
	cfg := p.edge.Config()
	var uris []string
	for _, u := range cfg.Users {
		if u.Enabled != nil && !*u.Enabled {
			continue
		}
		uris = append(uris, p.buildUserVSMURI(cfg, u, r))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"count": len(uris),
		"uris":  strings.Join(uris, "\n"),
	})
}

func (p *Panel) handleTransport(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := p.edge.Config()
		tr := cfg.Transport
		if tr.MaxStreamsPerSession <= 0 {
			tr.MaxStreamsPerSession = vsm.MaxStreamsPerSession
		}
		if tr.YamuxKeepAliveSec <= 0 {
			tr.YamuxKeepAliveSec = 47
		}
		if tr.YamuxWindowMB <= 0 {
			tr.YamuxWindowMB = 16
		}
		if tr.HandshakeTimeoutSec <= 0 {
			tr.HandshakeTimeoutSec = 15
		}
		if tr.UDPSessionTimeoutSec <= 0 {
			tr.UDPSessionTimeoutSec = 90
		}
		cd := cfg.ClientDefaults
		if cd.UTLSFingerprint == "" {
			cd.UTLSFingerprint = "chrome"
		}
		if cd.PoolSize <= 0 {
			cd.PoolSize = 4
		}
		if cd.RotationMinutes <= 0 {
			cd.RotationMinutes = 45
		}
		if cd.DoHServer == "" {
			cd.DoHServer = "https://1.1.1.1/dns-query"
		}
		if cd.TLSFragment.LengthMin <= 0 {
			cd.TLSFragment = camouflage.TLSFragConfig{Enabled: true, LengthMin: 120, LengthMax: 220, IntervalMinMs: 4, IntervalMaxMs: 12}
		}
		if cd.EcoCache.MinIntervalSec <= 0 {
			cd.EcoCache = camouflage.EcoCacheConfig{Enabled: true, MinIntervalSec: 35, MaxIntervalSec: 95, MaxRatioPct: 3.0}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"transport":      tr,
			"clientDefaults": cd,
		})

	case http.MethodPut:
		var req struct {
			Transport      vsm.TransportTuning       `json:"transport"`
			ClientDefaults vsm.ClientProfileDefaults `json:"clientDefaults"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid json")
			return
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		cfg := p.edge.Config()
		cfg.Transport = req.Transport
		cfg.ClientDefaults = req.ClientDefaults
		if err := p.saveConfigLocked(cfg); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		p.edge.AddLog("INFO", "PANEL", reqIP(r), "", "Updated transport & Anti-DPI tuning (Hot-Reload)")
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})

	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// handleReload — POST /api/reload: перечитать конфиг с диска + перезагрузить
// TLS-сертификат БЕЗ разрыва живых сессий (тот же путь, что SIGHUP).
func (p *Panel) handleReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p.mu.Lock()
	fn := p.reloader
	p.mu.Unlock()
	if fn == nil {
		writeErr(w, http.StatusServiceUnavailable, "reloader not attached")
		return
	}
	if err := fn(); err != nil {
		p.edge.AddLog("WARN", "PANEL", reqIP(r), "", fmt.Sprintf("Reload failed: %v", err))
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	p.edge.AddLog("INFO", "PANEL", reqIP(r), "", "Config + TLS reloaded via panel (hot-reload, live sessions intact)")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handlePQGenerate — POST /api/pq/generate: генерация seed ML-KEM-768,
// запись pqPrivateKey + pqPublicKey в clientDefaults, экспорт во все профили.
func (p *Panel) handlePQGenerate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	seed, err := proto.GeneratePQSeedB64()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	pub, err := proto.DerivePQPublicKeyB64(seed)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg := p.edge.Config()
	cfg.PQPrivateKey = seed
	cfg.ClientDefaults.PQPublicKey = pub
	if err := p.saveConfigLocked(cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	p.edge.AddLog("WARN", "PANEL", reqIP(r), "", "Post-Quantum keys rotated (X25519 + ML-KEM-768)")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pqPublicKey": pub})
}

func (p *Panel) handleTLSInfo(w http.ResponseWriter, r *http.Request) {
	cfg := p.edge.Config()
	writeJSON(w, http.StatusOK, InspectCert(cfg.TLSCertFile, cfg.TLSKeyFile))
}

func (p *Panel) safeCertPath(requested, defaultFile string) (string, error) {
	baseDir := "configs/certs"
	if p.configPath != "" {
		baseDir = filepath.Join(filepath.Dir(p.configPath), "certs")
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	name := strings.TrimSpace(requested)
	if name == "" {
		name = defaultFile
	} else {
		// Берём только имя файла, полностью исключая Path Traversal (../) и запись в произвольные пути.
		if strings.Contains(name, "..") {
			return "", fmt.Errorf("invalid path traversal in %q", requested)
		}
		name = filepath.Base(name)
	}
	if name == "." || name == "/" || name == "\\" || name == "" {
		name = defaultFile
	}
	if !strings.HasSuffix(strings.ToLower(name), ".pem") && !strings.HasSuffix(strings.ToLower(name), ".crt") && !strings.HasSuffix(strings.ToLower(name), ".key") {
		name += ".pem"
	}
	target := filepath.Join(absBase, name)
	rel, err := filepath.Rel(absBase, target)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("path escapes cert directory")
	}
	return target, nil
}

func (p *Panel) handleTLSGenerate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Domains   []string `json:"domains"`
		CertPath  string   `json:"certPath"`
		KeyPath   string   `json:"keyPath"`
		ValidDays int      `json:"validDays"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	certPath, err := p.safeCertPath(req.CertPath, "vsm-cert.pem")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	keyPath, err := p.safeCertPath(req.KeyPath, "vsm-key.pem")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	info, err := GenerateSelfSignedCert(req.Domains, certPath, keyPath, req.ValidDays)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	p.mu.Lock()
	cfg := p.edge.Config()
	cfg.TLSCertFile = certPath
	cfg.TLSKeyFile = keyPath
	_ = p.saveConfigLocked(cfg)
	p.mu.Unlock()
	p.edge.AddLog("INFO", "PANEL", reqIP(r), "", fmt.Sprintf("Generated ECDSA TLS cert (%s, %dd)", info.Subject, info.DaysLeft))
	writeJSON(w, http.StatusOK, info)
}

func (p *Panel) handleLogs(w http.ResponseWriter, r *http.Request) {
	level := r.URL.Query().Get("level")
	writeJSON(w, http.StatusOK, map[string]any{
		"logs": p.edge.Logs(250, level),
	})
}

func (p *Panel) handleBackup(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := p.edge.Config()
		w.Header().Set("Content-Disposition", `attachment; filename="vsm-server-backup.json"`)
		writeJSON(w, http.StatusOK, cfg)

	case http.MethodPost:
		var imported vsm.ServerConfig
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*1024*1024)).Decode(&imported); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid backup json")
			return
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		cur := p.edge.Config()
		// Сохраняем текущие крипто-ключи сервера и сессию панели, если в бэкапе пусто
		if imported.ServerPrivHex == "" {
			imported.ServerPrivHex = cur.ServerPrivHex
			imported.ServerPubHex = cur.ServerPubHex
		}
		if imported.Panel.PasswordHash == "" {
			imported.Panel = cur.Panel
		}
		if err := p.saveConfigLocked(imported); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		p.edge.AddLog("WARN", "PANEL", reqIP(r), "", "Restored configuration from backup")
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})

	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (p *Panel) handleCredentials(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		CurrentPassword string `json:"currentPassword"`
		NewUsername     string `json:"newUsername"`
		NewPassword     string `json:"newPassword"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	cfg := p.edge.Config()
	if !VerifyPassword(req.CurrentPassword, cfg.Panel.PasswordHash) {
		writeErr(w, http.StatusUnauthorized, "current password is incorrect")
		return
	}
	if strings.TrimSpace(req.NewUsername) != "" {
		cfg.Panel.Username = strings.TrimSpace(req.NewUsername)
	}
	if req.NewPassword != "" {
		if len(req.NewPassword) < 6 {
			writeErr(w, http.StatusBadRequest, "new password must be at least 6 characters")
			return
		}
		h, err := HashPassword(req.NewPassword)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		cfg.Panel.PasswordHash = h
		// Ротируем sessionKey, чтобы все ранее выданные cookie стали недействительны.
		newKeyHex := GenerateRandomHex(32)
		cfg.Panel.SessionKey = newKeyHex
		p.sessionKey = []byte(newKeyHex)
	}
	if err := p.saveConfigLocked(cfg); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Перевыпускаем свежий cookie текущей сессии администратора
	tok := signSessionToken(cfg.Panel.Username, p.sessionKey, time.Now().Add(sessionTTL).Unix())
	isHTTPS := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
	p.edge.AddLog("WARN", "PANEL", reqIP(r), cfg.Panel.Username, "Updated panel admin credentials (session key rotated)")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *Panel) handleSubscription(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(strings.TrimPrefix(r.URL.Path, "/sub/"))
	if token == "" {
		http.NotFound(w, r)
		return
	}
	cfg := p.edge.Config()
	stats := p.edge.UserStatsSnapshot()
	tokBytes := []byte(token)
	for _, u := range cfg.Users {
		if u.SubToken != "" && subtle.ConstantTimeCompare([]byte(u.SubToken), tokBytes) == 1 {
			if u.Enabled != nil && !*u.Enabled {
				http.Error(w, "subscription disabled", http.StatusForbidden)
				return
			}
			// V5 анти-слив: лимит устройств (HWID) — ?hwid= или X-Device-ID;
			// сверх maxDevices — 403 (пустой hwid — устройство не учитывается).
			hwid := strings.TrimSpace(r.URL.Query().Get("hwid"))
			if hwid == "" {
				hwid = strings.TrimSpace(r.Header.Get("X-VSM-HWID"))
			}
			if hwid == "" {
				hwid = strings.TrimSpace(r.Header.Get("X-Device-ID"))
			}
			if !p.edge.BindDevice(u.Name, hwid) {
				hwTag := vsm.NormalizeHWID(hwid)
				if len(hwTag) > 12 {
					hwTag = hwTag[:12] + "..."
				}
				_ = p.audit.Record("sub", "device_limit", u.Name, reqIP(r), "hwid="+hwTag)
				http.Error(w, "device limit reached", http.StatusForbidden)
				return
			}
			uri := p.buildUserVSMURI(cfg, u, r)
			st := stats[u.Name]
			up, dn := st.BytesUp, st.BytesDown
			if up == 0 && dn == 0 {
				dn = u.TrafficUsedBytes
			}
			// Запрещаем кэширование персонализированных подписок (содержат PSK) на всех уровнях (браузер/CDN/прокси).
			w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
			w.Header().Set("Pragma", "no-cache")
			w.Header().Set("CDN-Cache-Control", "no-store")
			w.Header().Set("Surrogate-Control", "no-store")
			// Если ссылку /sub/<token> открыл мобильный браузер (например после
			// сканирования QR-кода камерой телефона) — отдаём страницу с
			// авто-редиректом в приложение Sherme VPN (vsm://...) + кнопкой копирования.
			if r.URL.Query().Get("raw") != "1" && strings.Contains(r.Header.Get("Accept"), "text/html") {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				escURI := htmlEscape(uri)
				escName := htmlEscape(u.Name)
				jsURI, _ := json.Marshal(uri)
				_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="ru"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>VSM — %s</title><style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0b0f17;color:#e5e7eb;font-family:system-ui,-apple-system,sans-serif;padding:20px}.card{max-width:420px;width:100%%;background:#111827;border:1px solid #1f2937;border-radius:14px;padding:24px;text-align:center}h1{font-size:20px;margin:0 0 8px}p{color:#9ca3af;font-size:14px;margin:0 0 20px}.btn{display:block;width:100%%;box-sizing:border-box;padding:14px 16px;border-radius:10px;border:none;font-size:15px;font-weight:600;cursor:pointer;text-decoration:none;margin-bottom:10px}.primary{background:#10b981;color:#052e16}.sec{background:#1f2937;color:#e5e7eb}</style></head><body><div class="card"><h1>Подключение VSM (%s)</h1><p>Открываем профиль в приложении Sherme VPN…</p><a class="btn primary" id="open-btn" href="%s">Открыть в Sherme VPN</a><button class="btn sec" id="copy-btn" type="button">Скопировать ссылку vsm://</button></div><script>const u=%s;setTimeout(()=>{window.location.href=u;},150);document.getElementById('copy-btn').onclick=async()=>{try{await navigator.clipboard.writeText(u);document.getElementById('copy-btn').textContent='Скопировано!';}catch{prompt('Скопируйте ссылку:',u);}};</script></body></html>`, escName, escName, escURI, string(jsURI))
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Profile-Title", base64.StdEncoding.EncodeToString([]byte("VSM-"+u.Name)))
			w.Header().Set("Subscription-Userinfo", fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", up, dn, u.TrafficLimitBytes, u.ExpiresAt))
			_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(uri + "\n"))))
			return
		}
	}
	http.NotFound(w, r)
}
