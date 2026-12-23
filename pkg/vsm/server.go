package vsm

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"

	"vsm-core/pkg/camouflage"
	"vsm-core/pkg/proto"
)

const MaxStreamsPerSession = 1024

var wsServerWritePool = sync.Pool{}

type PanelSettings struct {
	Enabled      bool   `json:"enabled"`
	ListenAddr   string `json:"listenAddr,omitempty"`
	BasePath     string `json:"basePath,omitempty"`
	Username     string `json:"username,omitempty"`
	PasswordHash string `json:"passwordHash,omitempty"`
	SessionKey   string `json:"sessionKey,omitempty"`
}

type TransportTuning struct {
	MaxStreamsPerSession int `json:"maxStreamsPerSession,omitempty"` // default 512
	MaxGlobalSessions    int `json:"maxGlobalSessions,omitempty"`    // 0 = unlimited
	YamuxKeepAliveSec    int `json:"yamuxKeepAliveSec,omitempty"`    // default 47
	YamuxWindowMB        int `json:"yamuxWindowMb,omitempty"`        // default 4
	HandshakeTimeoutSec  int `json:"handshakeTimeoutSec,omitempty"`  // default 15
	UDPSessionTimeoutSec int `json:"udpSessionTimeoutSec,omitempty"` // default 90
}

type ClientProfileDefaults struct {
	UTLSFingerprint string                    `json:"utlsFingerprint,omitempty"` // chrome | firefox | safari | edge | ios | random
	PoolSize        int                       `json:"poolSize,omitempty"`        // default 4
	RotationMinutes int                       `json:"rotationMinutes,omitempty"` // default 45
	DoHServer       string                    `json:"dohServer,omitempty"`       // default https://1.1.1.1/dns-query
	EdgeIP          string                    `json:"edgeIp,omitempty"`
	TLSFragment     camouflage.TLSFragConfig  `json:"tlsFragment,omitempty"`
	EcoCache        camouflage.EcoCacheConfig `json:"ecoCache,omitempty"`
}

type ActiveSessionInfo struct {
	ID          string `json:"id"`
	User        string `json:"user"`
	IP          string `json:"ip"`
	ConnectedAt int64  `json:"connectedAt"`
	Streams     int32  `json:"streams"`
	BytesUp     int64  `json:"bytesUp"`
	BytesDown   int64  `json:"bytesDown"`
}

type liveSession struct {
	id          string
	user        string
	ip          string
	connectedAt int64
	streams     *atomic.Int32
	bytesUp     atomic.Int64
	bytesDown   atomic.Int64
	closeFn     func()
}

type ServerConfig struct {
	ListenAddr      string                 `json:"listenAddr"`
	PublicDomain    string                 `json:"publicDomain,omitempty"`
	RelayUpstream   string                 `json:"relayUpstream"`
	WSPathPrefix    string                 `json:"wsPathPrefix,omitempty"`    // default "/live/chat/"
	XHTTPPathPrefix string                 `json:"xhttpPathPrefix,omitempty"` // default "/live/hls/stream/"
	ServerPrivHex   string                 `json:"serverPrivHex"`
	ServerPubHex    string                 `json:"serverPubHex,omitempty"`
	AllowPrivate    bool                   `json:"allowPrivate"`
	BlockedDomains  []string               `json:"blockedDomains,omitempty"`
	BlockedCIDRs    []string               `json:"blockedCidrs,omitempty"`
	BlockedPorts    []uint16               `json:"blockedPorts,omitempty"`
	RateLimitPerMin int                    `json:"rateLimitPerMin,omitempty"` // default 30 per IP
	TLSCertFile     string                 `json:"tlsCertFile,omitempty"`
	TLSKeyFile      string                 `json:"tlsKeyFile,omitempty"`
	Transport       TransportTuning        `json:"transport,omitempty"`
	ClientDefaults  ClientProfileDefaults  `json:"clientDefaults,omitempty"`
	Camouflage      camouflage.SiteProfile `json:"camouflage,omitempty"`
	Panel           PanelSettings          `json:"panel,omitempty"`
	Users           []proto.UserConfig     `json:"users"`
}

// LogEntry хранит событие для вкладки Live Logs в веб-панели.
type LogEntry struct {
	Time     int64  `json:"time"`
	Level    string `json:"level"`    // INFO, WARN, SEC, DECOY
	Category string `json:"category"` // AUTH, PROXY, ACL, PANEL, SYS
	IP       string `json:"ip,omitempty"`
	User     string `json:"user,omitempty"`
	Message  string `json:"message"`
}

// UserRuntimeStats хранит живую статистику по конкретному пользователю.
type UserRuntimeStats struct {
	Name           string `json:"name"`
	ActiveSessions int64  `json:"activeSessions"`
	BytesUp        int64  `json:"bytesUp"`
	BytesDown      int64  `json:"bytesDown"`
	LastSeen       int64  `json:"lastSeen"`
	LastIP         string `json:"lastIp"`
}

// ThroughputPoint — точка графика скорости (байт/сек) для Dashboard.
type ThroughputPoint struct {
	Time  int64 `json:"time"`
	UpBps int64 `json:"upBps"`
	DnBps int64 `json:"dnBps"`
}

// ServerTelemetry — снимок состояния сервера для Dashboard API.
type ServerTelemetry struct {
	StartedAt      int64             `json:"startedAt"`
	UptimeSec      int64             `json:"uptimeSec"`
	ActiveSessions int64             `json:"activeSessions"`
	ActiveStreams  int64             `json:"activeStreams"`
	TotalUpBytes   int64             `json:"totalUpBytes"`
	TotalDnBytes   int64             `json:"totalDnBytes"`
	CurrentUpBps   int64             `json:"currentUpBps"`
	CurrentDnBps   int64             `json:"currentDnBps"`
	HandshakesOK   int64             `json:"handshakesOk"`
	HandshakesFail int64             `json:"handshakesFail"`
	ProbesBlocked  int64             `json:"probesBlocked"`
	DecoyHits      int64             `json:"decoyHits"`
	NonceCacheSize int               `json:"nonceCacheSize"`
	History        []ThroughputPoint `json:"history"`
}

var udpBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65535)
		return &b
	},
}

var (
	_, cgnatNet, _     = net.ParseCIDR("100.64.0.0/10")
	_, thisNet, _      = net.ParseCIDR("0.0.0.0/8")
	_, ietfProtoNet, _ = net.ParseCIDR("192.0.0.0/24")
	_, benchNet, _     = net.ParseCIDR("198.18.0.0/15")
)

func isPrivateOrReservedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, netBlock := range []*net.IPNet{cgnatNet, thisNet, ietfProtoNet, benchNet} {
		if netBlock != nil && netBlock.Contains(ip) {
			return true
		}
	}
	return false
}

func isDomainBlocked(host string, blocked []string) bool {
	if len(blocked) == 0 {
		return false
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, rule := range blocked {
		r := strings.ToLower(strings.TrimSpace(rule))
		if r == "" {
			continue
		}
		if strings.HasPrefix(r, "*.") {
			suffix := r[1:] // ".example.com"
			if strings.HasSuffix(h, suffix) || h == r[2:] {
				return true
			}
		} else if h == r || strings.HasSuffix(h, "."+r) {
			return true
		}
	}
	return false
}

func isIPBlockedByCIDRs(ip net.IP, cidrs []*net.IPNet) bool {
	if ip == nil || len(cidrs) == 0 {
		return false
	}
	for _, c := range cidrs {
		if c.Contains(ip) {
			return true
		}
	}
	return false
}

func isPortBlocked(port uint16, blocked []uint16) bool {
	for _, p := range blocked {
		if p == port {
			return true
		}
	}
	return false
}

func parseBlockedCIDRs(raw []string) []*net.IPNet {
	var out []*net.IPNet
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			if ip := net.ParseIP(s); ip != nil {
				if ip.To4() != nil {
					s += "/32"
				} else {
					s += "/128"
				}
			}
		}
		if _, n, err := net.ParseCIDR(s); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func resolveSafeIP(ctx context.Context, host string, allowPrivate bool, blockedDomains []string, blockedCIDRs []*net.IPNet) (string, error) {
	if isDomainBlocked(host, blockedDomains) {
		return "", fmt.Errorf("blocked by domain acl: %s", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if !allowPrivate && isPrivateOrReservedIP(ip) {
			return "", fmt.Errorf("blocked private ip: %s", host)
		}
		if isIPBlockedByCIDRs(ip, blockedCIDRs) {
			return "", fmt.Errorf("blocked by cidr acl: %s", host)
		}
		return ip.String(), nil
	}
	dCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(dCtx, host)
	if err != nil || len(addrs) == 0 {
		return "", fmt.Errorf("dns lookup failed for %s", host)
	}
	for _, a := range addrs {
		if isIPBlockedByCIDRs(a.IP, blockedCIDRs) {
			continue
		}
		if allowPrivate || !isPrivateOrReservedIP(a.IP) {
			return a.IP.String(), nil
		}
	}
	return "", fmt.Errorf("blocked resolved host: %s", host)
}

func dialTargetTCP(host string, port uint16, allowPrivate bool, blockedDomains []string, blockedCIDRs []*net.IPNet, blockedPorts []uint16) (net.Conn, error) {
	if isPortBlocked(port, blockedPorts) {
		return nil, fmt.Errorf("blocked port: %d", port)
	}
	ipStr, err := resolveSafeIP(context.Background(), host, allowPrivate, blockedDomains, blockedCIDRs)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialTimeout("tcp", proto.JoinHostPort(ipStr, port), 10*time.Second)
	if err == nil {
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
	}
	return conn, err
}

func dialTargetUDP(host string, port uint16, allowPrivate bool, blockedDomains []string, blockedCIDRs []*net.IPNet, blockedPorts []uint16) (*net.UDPConn, error) {
	if isPortBlocked(port, blockedPorts) {
		return nil, fmt.Errorf("blocked port: %d", port)
	}
	ipStr, err := resolveSafeIP(context.Background(), host, allowPrivate, blockedDomains, blockedCIDRs)
	if err != nil {
		return nil, err
	}
	raddr, err := net.ResolveUDPAddr("udp", proto.JoinHostPort(ipStr, port))
	if err != nil {
		return nil, err
	}
	return net.DialUDP("udp", nil, raddr)
}

type ipRateLimiter struct {
	mu        sync.Mutex
	buckets   map[string]*rateBucket
	lastPrune int64
}

type rateBucket struct {
	count   int
	resetAt int64
}

func newIPRateLimiter() *ipRateLimiter {
	return &ipRateLimiter{buckets: make(map[string]*rateBucket)}
}

func (l *ipRateLimiter) Allow(ip string, maxPerMin int) bool {
	if maxPerMin <= 0 {
		maxPerMin = 30
	}
	now := time.Now().Unix()
	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.buckets) > 16384 && now-l.lastPrune >= 30 {
		l.lastPrune = now
		for k, b := range l.buckets {
			if now >= b.resetAt {
				delete(l.buckets, k)
			}
		}
	}
	b, ok := l.buckets[ip]
	if !ok || now >= b.resetAt {
		l.buckets[ip] = &rateBucket{count: 1, resetAt: now + 60}
		return true
	}
	if b.count >= maxPerMin {
		return false
	}
	b.count++
	return true
}

type userCounters struct {
	activeSessions atomic.Int64
	bytesUp        atomic.Int64
	bytesDown      atomic.Int64
	lastSeen       atomic.Int64
	lastIP         atomic.Value // string
}

// EdgeServer управляет защищённым VSM-сервером, универсальным reverse-proxy приманкой,
// живой телеметрией, лимитами пользователей и hot-reload без перезапуска.
type EdgeServer struct {
	cfgMu           sync.RWMutex
	cfg             ServerConfig
	relayURL        *url.URL
	reverseProxy    *httputil.ReverseProxy
	wsPathPrefix    string
	xhttpPathPrefix string
	serverPriv      *ecdh.PrivateKey
	userReg         *proto.UserRegistry
	nonceCache      *proto.NonceCache
	limiter         *ipRateLimiter
	wsUpgrader      websocket.Upgrader
	startedAt       int64

	// packet-up (xhttpMode "packet-up"): реестр сессий по случайному sid.
	packetSessions *packetSessionRegistry
	packetRegOnce  sync.Once

	activeSessions atomic.Int64
	activeStreams  atomic.Int64
	totalUpBytes   atomic.Int64
	totalDnBytes   atomic.Int64
	handshakesOK   atomic.Int64
	handshakesFail atomic.Int64
	probesBlocked  atomic.Int64
	decoyHits      atomic.Int64

	userStatsMu sync.RWMutex
	userStats   map[string]*userCounters

	liveSessMu  sync.RWMutex
	liveSess    map[string]*liveSession
	sessSeq     atomic.Uint64
	blockedNets []*net.IPNet

	histMu     sync.RWMutex
	history    []ThroughputPoint
	lastUpSnap int64
	lastDnSnap int64
	curUpBps   atomic.Int64
	curDnBps   atomic.Int64

	logMu       sync.RWMutex
	logs        []LogEntry
	stopSampler chan struct{}
}

func buildDecoyReverseProxy(relayURL *url.URL) *httputil.ReverseProxy {
	rp := &httputil.ReverseProxy{
		FlushInterval: -1,
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          128,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   8 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
		},
		Director: func(req *http.Request) {
			req.URL.Scheme = relayURL.Scheme
			req.URL.Host = relayURL.Host
			// КРИТИЧНО для маскировки под любой сторонний HTTPS-сайт:
			// переписываем Host на домен сайта-приманки, иначе CDN/nginx отдаст 403/421.
			req.Host = relayURL.Host
			// Установка nil-слайса запрещает httputil.ReverseProxy автоматически дописывать X-Forwarded-For.
			req.Header["X-Forwarded-For"] = nil
			req.Header.Del("X-Forwarded-Host")
			req.Header.Del("X-Forwarded-Proto")
			req.Header.Del("Via")
			if _, ok := req.Header["User-Agent"]; !ok {
				req.Header.Set("User-Agent", camouflage.DefaultUA)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			// Не отдаём HSTS чужого домена, если локальный edge тестируется или использует свой сертификат
			resp.Header.Del("Alt-Svc")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			// Не светим адрес upstream в теле ошибки (anti-fingerprint)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("<!doctype html><html><head><title>502 Bad Gateway</title></head><body><h1>502 Bad Gateway</h1></body></html>"))
		},
	}
	return rp
}

func NewEdgeServer(cfg ServerConfig) (*EdgeServer, error) {
	if cfg.RelayUpstream == "" {
		cfg.RelayUpstream = "http://127.0.0.1:3000"
	}
	if cfg.WSPathPrefix == "" {
		cfg.WSPathPrefix = "/live/chat/"
	}
	if cfg.XHTTPPathPrefix == "" {
		cfg.XHTTPPathPrefix = "/live/hls/stream/"
	}
	if cfg.RateLimitPerMin <= 0 {
		cfg.RateLimitPerMin = 30
	}
	serverPriv, err := proto.ParseX25519Priv(cfg.ServerPrivHex)
	if err != nil {
		return nil, fmt.Errorf("invalid serverPrivHex: %w", err)
	}
	if cfg.ServerPubHex == "" {
		cfg.ServerPubHex = hex.EncodeToString(serverPriv.PublicKey().Bytes())
	}
	var userReg *proto.UserRegistry
	if cfg.Panel.Enabled {
		userReg, err = proto.NewDynamicUserRegistry(cfg.Users)
	} else {
		userReg, err = proto.NewUserRegistry(cfg.Users)
	}
	if err != nil {
		return nil, fmt.Errorf("user registry error: %w", err)
	}
	relayURL, err := url.Parse(cfg.RelayUpstream)
	if err != nil || relayURL.Host == "" {
		return nil, fmt.Errorf("invalid relayUpstream: %w", err)
	}

	s := &EdgeServer{
		cfg:             cfg,
		relayURL:        relayURL,
		reverseProxy:    buildDecoyReverseProxy(relayURL),
		wsPathPrefix:    normalizeWSPrefix(cfg.WSPathPrefix),
		xhttpPathPrefix: normalizeXHTTPPrefix(cfg.XHTTPPathPrefix),
		serverPriv:      serverPriv,
		userReg:         userReg,
		nonceCache:      proto.NewNonceCache(),
		limiter:         newIPRateLimiter(),
		startedAt:       time.Now().Unix(),
		userStats:       make(map[string]*userCounters),
		liveSess:        make(map[string]*liveSession),
		blockedNets:     parseBlockedCIDRs(cfg.BlockedCIDRs),
		history:         make([]ThroughputPoint, 0, 60),
		logs:            make([]LogEntry, 0, 256),
		stopSampler:     make(chan struct{}),
	}
	// Инициализируем уже накопленный трафик пользователей из конфига
	for _, u := range cfg.Users {
		uc := s.getOrCreateUserCounters(u.Name)
		if u.TrafficUsedBytes > 0 {
			uc.bytesDown.Store(u.TrafficUsedBytes)
		}
	}

	// Защищённый CheckOrigin: разрешаем same-origin или пустой Origin, блокируем сторонние сайты.
	// 16 КБ буфер + WriteBufferPool экономит ~112 КБ RAM на каждый туннель (~6.7 ГБ на 60k юзерах).
	s.wsUpgrader = websocket.Upgrader{
		ReadBufferSize:  16 * 1024,
		WriteBufferSize: 16 * 1024,
		WriteBufferPool: &wsServerWritePool,
		CheckOrigin: func(r *http.Request) bool {
			origin := strings.TrimSpace(r.Header.Get("Origin"))
			if origin == "" {
				return true
			}
			ou, err := url.Parse(origin)
			if err != nil || ou.Host == "" {
				return false
			}
			return strings.EqualFold(ou.Host, r.Host)
		},
	}

	go s.runThroughputSampler()
	go s.runPacketSessionReaper()
	s.AddLog("INFO", "SYS", "", "", fmt.Sprintf("VSM EdgeServer initialized (decoy=%s, ws=%s)", cfg.RelayUpstream, s.wsPathPrefix))
	return s, nil
}

func normalizeWSPrefix(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/live/chat/"
	}
	// Если передан шаблон вида "/api/v2/stream/{item}", берём статический префикс до "{"
	if idx := strings.Index(p, "{"); idx >= 0 {
		p = p[:idx]
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

func normalizeXHTTPPrefix(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/live/hls/stream/"
	}
	if idx := strings.Index(p, "{"); idx >= 0 {
		p = p[:idx]
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

func (s *EdgeServer) Close() {
	select {
	case <-s.stopSampler:
	default:
		close(s.stopSampler)
	}
	s.packetRegOnce.Do(func() { s.packetSessions = newPacketSessionRegistry() })
	s.packetSessions.mu.RLock()
	var all []*packetSession
	for _, ps := range s.packetSessions.bySID {
		all = append(all, ps)
	}
	s.packetSessions.mu.RUnlock()
	for _, ps := range all {
		ps.close()
	}
}

func (s *EdgeServer) runThroughputSampler() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopSampler:
			return
		case <-ticker.C:
			up := s.totalUpBytes.Load()
			dn := s.totalDnBytes.Load()
			upBps := (up - s.lastUpSnap) / 2
			dnBps := (dn - s.lastDnSnap) / 2
			if upBps < 0 {
				upBps = 0
			}
			if dnBps < 0 {
				dnBps = 0
			}
			s.lastUpSnap = up
			s.lastDnSnap = dn
			s.curUpBps.Store(upBps)
			s.curDnBps.Store(dnBps)

			pt := ThroughputPoint{Time: time.Now().Unix(), UpBps: upBps, DnBps: dnBps}
			s.histMu.Lock()
			if len(s.history) >= 60 {
				s.history = append(s.history[1:], pt)
			} else {
				s.history = append(s.history, pt)
			}
			s.histMu.Unlock()
		}
	}
}

func (s *EdgeServer) AddLog(level, category, ip, user, msg string) {
	entry := LogEntry{
		Time:     time.Now().Unix(),
		Level:    level,
		Category: category,
		IP:       ip,
		User:     user,
		Message:  msg,
	}
	s.logMu.Lock()
	if len(s.logs) >= 500 {
		s.logs = append(s.logs[1:], entry)
	} else {
		s.logs = append(s.logs, entry)
	}
	s.logMu.Unlock()
}

func (s *EdgeServer) Logs(limit int, levelFilter string) []LogEntry {
	s.logMu.RLock()
	defer s.logMu.RUnlock()
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	var out []LogEntry
	for i := len(s.logs) - 1; i >= 0 && len(out) < limit; i-- {
		e := s.logs[i]
		if levelFilter != "" && !strings.EqualFold(e.Level, levelFilter) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func (s *EdgeServer) getOrCreateUserCounters(name string) *userCounters {
	s.userStatsMu.RLock()
	uc, ok := s.userStats[name]
	s.userStatsMu.RUnlock()
	if ok {
		return uc
	}
	s.userStatsMu.Lock()
	defer s.userStatsMu.Unlock()
	if uc, ok = s.userStats[name]; ok {
		return uc
	}
	uc = &userCounters{}
	s.userStats[name] = uc
	return uc
}

func (s *EdgeServer) UserStatsSnapshot() map[string]UserRuntimeStats {
	s.userStatsMu.RLock()
	defer s.userStatsMu.RUnlock()
	out := make(map[string]UserRuntimeStats, len(s.userStats))
	for name, uc := range s.userStats {
		ip, _ := uc.lastIP.Load().(string)
		out[name] = UserRuntimeStats{
			Name:           name,
			ActiveSessions: uc.activeSessions.Load(),
			BytesUp:        uc.bytesUp.Load(),
			BytesDown:      uc.bytesDown.Load(),
			LastSeen:       uc.lastSeen.Load(),
			LastIP:         ip,
		}
	}
	return out
}

func (s *EdgeServer) ResetUserTraffic(name string) {
	uc := s.getOrCreateUserCounters(name)
	uc.bytesUp.Store(0)
	uc.bytesDown.Store(0)
}

func (s *EdgeServer) ResetAllTraffic() {
	s.userStatsMu.RLock()
	defer s.userStatsMu.RUnlock()
	for _, uc := range s.userStats {
		uc.bytesUp.Store(0)
		uc.bytesDown.Store(0)
	}
}

func (s *EdgeServer) ActiveSessionsList() []ActiveSessionInfo {
	s.liveSessMu.RLock()
	defer s.liveSessMu.RUnlock()
	out := make([]ActiveSessionInfo, 0, len(s.liveSess))
	for _, ls := range s.liveSess {
		out = append(out, ActiveSessionInfo{
			ID:          ls.id,
			User:        ls.user,
			IP:          ls.ip,
			ConnectedAt: ls.connectedAt,
			Streams:     ls.streams.Load(),
			BytesUp:     ls.bytesUp.Load(),
			BytesDown:   ls.bytesDown.Load(),
		})
	}
	return out
}

func (s *EdgeServer) RenameUserStats(oldName, newName string) {
	if oldName == "" || newName == "" || oldName == newName {
		return
	}
	s.userStatsMu.Lock()
	if uc, ok := s.userStats[oldName]; ok {
		s.userStats[newName] = uc
		delete(s.userStats, oldName)
	}
	s.userStatsMu.Unlock()
}

func (s *EdgeServer) KickUserSessions(userName string) int {
	var toClose []func()
	s.liveSessMu.RLock()
	for _, ls := range s.liveSess {
		if ls.user == userName && ls.closeFn != nil {
			toClose = append(toClose, ls.closeFn)
		}
	}
	s.liveSessMu.RUnlock()
	for _, fn := range toClose {
		fn()
	}
	return len(toClose)
}

func (s *EdgeServer) KickSession(id string) bool {
	s.liveSessMu.RLock()
	ls, ok := s.liveSess[id]
	var closeFn func()
	if ok {
		closeFn = ls.closeFn
	}
	s.liveSessMu.RUnlock()
	if !ok {
		return false
	}
	if closeFn != nil {
		closeFn()
	}
	s.AddLog("WARN", "PANEL", ls.ip, ls.user, fmt.Sprintf("Admin disconnected session %s", id))
	return true
}

func (s *EdgeServer) Telemetry() ServerTelemetry {
	s.histMu.RLock()
	hist := make([]ThroughputPoint, len(s.history))
	copy(hist, s.history)
	s.histMu.RUnlock()

	now := time.Now().Unix()
	return ServerTelemetry{
		StartedAt:      s.startedAt,
		UptimeSec:      now - s.startedAt,
		ActiveSessions: s.activeSessions.Load(),
		ActiveStreams:  s.activeStreams.Load(),
		TotalUpBytes:   s.totalUpBytes.Load(),
		TotalDnBytes:   s.totalDnBytes.Load(),
		CurrentUpBps:   s.curUpBps.Load(),
		CurrentDnBps:   s.curDnBps.Load(),
		HandshakesOK:   s.handshakesOK.Load(),
		HandshakesFail: s.handshakesFail.Load(),
		ProbesBlocked:  s.probesBlocked.Load(),
		DecoyHits:      s.decoyHits.Load(),
		NonceCacheSize: s.nonceCache.Size(),
		History:        hist,
	}
}

func (s *EdgeServer) Config() ServerConfig {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	cp := s.cfg
	cp.Users = append([]proto.UserConfig(nil), s.cfg.Users...)
	cp.BlockedDomains = append([]string(nil), s.cfg.BlockedDomains...)
	return cp
}

// UpdateConfig горячо применяет изменения конфига (пользователи, сайт-приманка, WS-путь, ACL, лимиты) без перезапуска.
func (s *EdgeServer) UpdateConfig(next ServerConfig) error {
	if next.RelayUpstream == "" {
		next.RelayUpstream = "http://127.0.0.1:3000"
	}
	relayURL, err := url.Parse(next.RelayUpstream)
	if err != nil || relayURL.Host == "" {
		return fmt.Errorf("invalid relayUpstream: %w", err)
	}
	if err := s.userReg.Replace(next.Users); err != nil {
		return err
	}
	wsPref := normalizeWSPrefix(next.WSPathPrefix)
	xhttpPref := normalizeXHTTPPrefix(next.XHTTPPathPrefix)
	rp := buildDecoyReverseProxy(relayURL)

	s.cfgMu.Lock()
	s.cfg = next
	s.relayURL = relayURL
	s.reverseProxy = rp
	s.wsPathPrefix = wsPref
	s.xhttpPathPrefix = xhttpPref
	s.blockedNets = parseBlockedCIDRs(next.BlockedCIDRs)
	s.cfgMu.Unlock()

	// Отключаем активные сессии удалённых, выключенных или просроченных пользователей немедленно.
	nowSec := time.Now().Unix()
	allowed := make(map[string]bool, len(next.Users))
	for _, u := range next.Users {
		en := u.Enabled == nil || *u.Enabled
		notExp := u.ExpiresAt == 0 || nowSec <= u.ExpiresAt
		if en && notExp {
			allowed[u.Name] = true
		}
	}
	var toKick []func()
	s.liveSessMu.RLock()
	for _, ls := range s.liveSess {
		if !allowed[ls.user] && ls.closeFn != nil {
			toKick = append(toKick, ls.closeFn)
		}
	}
	s.liveSessMu.RUnlock()
	for _, fn := range toKick {
		fn()
	}

	s.AddLog("INFO", "SYS", "", "", fmt.Sprintf("Hot-reloaded config (users=%d, decoy=%s, ws=%s)", len(next.Users), next.RelayUpstream, wsPref))
	return nil
}

func clientIPFromRequest(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func antiProbeJitterDelay() {
	n, err := rand.Int(rand.Reader, big.NewInt(140))
	if err != nil {
		return
	}
	time.Sleep(time.Duration(35+n.Int64()) * time.Millisecond)
}

func (s *EdgeServer) matchWSPath(path string) bool {
	s.cfgMu.RLock()
	pref := s.wsPathPrefix
	s.cfgMu.RUnlock()
	if strings.HasSuffix(pref, "/") {
		return strings.HasPrefix(path, pref)
	}
	return path == pref || strings.HasPrefix(path, pref+"/")
}

func (s *EdgeServer) matchXHTTPPath(path string) bool {
	s.cfgMu.RLock()
	pref := s.xhttpPathPrefix
	s.cfgMu.RUnlock()
	if strings.HasSuffix(pref, "/") {
		return strings.HasPrefix(path, pref)
	}
	return path == pref || strings.HasPrefix(path, pref+"/")
}

func (s *EdgeServer) handleXHTTP(
	w http.ResponseWriter,
	r *http.Request,
	rp *httputil.ReverseProxy,
	allowPrivate bool,
	blockedDomains []string,
	blockedCIDRs []*net.IPNet,
	blockedPorts []uint16,
	rateLimit int,
	tuning TransportTuning,
) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		s.decoyHits.Add(1)
		rp.ServeHTTP(w, r)
		return
	}

	// Читаем первые 2 байта: если это обычная JSON-телеметрия браузера ('{') или короткий запрос,
	// прозрачно восстанавливаем тело и отдаём сайту-приманке без единой ошибки.
	var lenHdr [2]byte
	nHdr, err := io.ReadFull(r.Body, lenHdr[:])
	if err != nil {
		if nHdr > 0 {
			r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(lenHdr[:nHdr]), r.Body))
		}
		s.decoyHits.Add(1)
		rp.ServeHTTP(w, r)
		return
	}
	frameLen := int(binary.BigEndian.Uint16(lenHdr[:]))
	if lenHdr[0] == '{' || frameLen < 64 || frameLen > 1024 {
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(lenHdr[:]), r.Body))
		s.decoyHits.Add(1)
		rp.ServeHTTP(w, r)
		return
	}

	payload := make([]byte, frameLen)
	nPay, err := io.ReadFull(r.Body, payload)
	if err != nil {
		peeked := append(append([]byte(nil), lenHdr[:]...), payload[:nPay]...)
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(peeked), r.Body))
		s.decoyHits.Add(1)
		rp.ServeHTTP(w, r)
		return
	}

	clientIP := clientIPFromRequest(r)
	if !s.limiter.Allow(clientIP, rateLimit) {
		s.probesBlocked.Add(1)
		s.AddLog("SEC", "AUTH", clientIP, "", "Rate limit exceeded on XHTTP")
		peeked := append(append([]byte(nil), lenHdr[:]...), payload...)
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(peeked), r.Body))
		rp.ServeHTTP(w, r)
		return
	}

	keys, ackPacket, err := proto.VerifyClientHandshake(payload, s.serverPriv, s.userReg, s.nonceCache)
	if err != nil {
		s.handshakesFail.Add(1)
		s.probesBlocked.Add(1)
		s.AddLog("SEC", "AUTH", clientIP, "", fmt.Sprintf("Rejected XHTTP handshake: %v", err))
		antiProbeJitterDelay()
		peeked := append(append([]byte(nil), lenHdr[:]...), payload...)
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(peeked), r.Body))
		rp.ServeHTTP(w, r)
		return
	}

	uc := s.getOrCreateUserCounters(keys.UserName)
	var sessionStreams atomic.Int32
	sessID := fmt.Sprintf("vsm-h2-%d", s.sessSeq.Add(1))
	reqCtx, cancelReq := context.WithCancel(r.Context())
	defer cancelReq()

	ls := &liveSession{
		id:          sessID,
		user:        keys.UserName,
		ip:          clientIP,
		connectedAt: time.Now().Unix(),
		streams:     &sessionStreams,
		closeFn:     func() { cancelReq(); _ = r.Body.Close() },
	}

	s.liveSessMu.Lock()
	if uk, ok := s.userReg.Get(keys.UserName); ok {
		if uk.MaxSessions > 0 && int(uc.activeSessions.Load()) >= uk.MaxSessions {
			s.liveSessMu.Unlock()
			s.handshakesFail.Add(1)
			s.AddLog("WARN", "ACL", clientIP, keys.UserName, fmt.Sprintf("Max sessions limit reached (%d)", uk.MaxSessions))
			antiProbeJitterDelay()
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		if uk.TrafficLimitBytes > 0 && (uc.bytesUp.Load()+uc.bytesDown.Load()) >= uk.TrafficLimitBytes {
			s.liveSessMu.Unlock()
			s.handshakesFail.Add(1)
			s.AddLog("WARN", "ACL", clientIP, keys.UserName, "Traffic quota exceeded")
			antiProbeJitterDelay()
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	if tuning.MaxGlobalSessions > 0 && int(s.activeSessions.Load()) >= tuning.MaxGlobalSessions {
		s.liveSessMu.Unlock()
		s.handshakesFail.Add(1)
		s.AddLog("WARN", "ACL", clientIP, keys.UserName, fmt.Sprintf("Global max sessions reached (%d)", tuning.MaxGlobalSessions))
		antiProbeJitterDelay()
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	s.liveSess[sessID] = ls
	s.activeSessions.Add(1)
	uc.activeSessions.Add(1)
	s.liveSessMu.Unlock()

	defer func() {
		s.liveSessMu.Lock()
		delete(s.liveSess, sessID)
		s.liveSessMu.Unlock()
		s.activeSessions.Add(-1)
		uc.activeSessions.Add(-1)
		uc.lastSeen.Store(time.Now().Unix())
		s.AddLog("INFO", "AUTH", clientIP, keys.UserName, fmt.Sprintf("VSM XHTTP tunnel closed (%s)", sessID))
	}()

	// Отправляем ответ в стиле реального HLS видео-сегмента (.ts) + ACK-фрейм
	w.Header().Set("Content-Type", "video/mp2t")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if err := proto.WriteXHTTPHandshakeFrame(w, ackPacket); err != nil {
		return
	}
	flusher.Flush()

	aeadConn := proto.NewAEADStreamConn(
		r.Body,
		w,
		flusher.Flush,
		func() error {
			cancelReq()
			return r.Body.Close()
		},
		clientIP,
		false,
		keys,
	)
	defer aeadConn.Close()

	// Закрываем туннель при обрыве HTTP/2-потока со стороны клиента
	go func() {
		<-reqCtx.Done()
		_ = aeadConn.Close()
	}()

	s.liveSessMu.Lock()
	ls.closeFn = func() { _ = aeadConn.Close() }
	s.liveSessMu.Unlock()

	s.handshakesOK.Add(1)
	uc.lastSeen.Store(time.Now().Unix())
	uc.lastIP.Store(clientIP)
	s.AddLog("INFO", "AUTH", clientIP, keys.UserName, fmt.Sprintf("VSM XHTTP/H2 tunnel established (%s)", sessID))

	aeadConn.SetTrafficHook(func(sent, recv int64) {
		if sent > 0 {
			s.totalDnBytes.Add(sent)
			uc.bytesDown.Add(sent)
			ls.bytesDown.Add(sent)
		}
		if recv > 0 {
			s.totalUpBytes.Add(recv)
			uc.bytesUp.Add(recv)
			ls.bytesUp.Add(recv)
		}
		now := time.Now().Unix()
		uc.lastSeen.Store(now)
		if uk, ok := s.userReg.Get(keys.UserName); !ok || !uk.Enabled ||
			(uk.ExpiresAt > 0 && now > uk.ExpiresAt) ||
			(uk.TrafficLimitBytes > 0 && (uc.bytesUp.Load()+uc.bytesDown.Load()) >= uk.TrafficLimitBytes) {
			go func() { _ = aeadConn.Close() }()
		}
	})

	winMB := tuning.YamuxWindowMB
	if winMB <= 0 {
		winMB = 16
	}
	maxStr := tuning.MaxStreamsPerSession
	if maxStr <= 0 {
		maxStr = MaxStreamsPerSession
	}
	udpTimeout := tuning.UDPSessionTimeoutSec
	if udpTimeout <= 0 {
		udpTimeout = 90
	}

	ymCfg := yamux.DefaultConfig()
	ymCfg.EnableKeepAlive = false
	ymCfg.ConnectionWriteTimeout = 30 * time.Second
	ymCfg.MaxStreamWindowSize = uint32(winMB) * 1024 * 1024
	ymCfg.AcceptBacklog = 1024
	ymCfg.LogOutput = io.Discard

	sess, err := yamux.Server(aeadConn, ymCfg)
	if err != nil {
		return
	}
	defer sess.Close()

	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			return
		}
		if uk, ok := s.userReg.Get(keys.UserName); ok {
			if !uk.Enabled || (uk.ExpiresAt > 0 && time.Now().Unix() > uk.ExpiresAt) ||
				(uk.TrafficLimitBytes > 0 && (uc.bytesUp.Load()+uc.bytesDown.Load()) >= uk.TrafficLimitBytes) {
				_ = stream.Close()
				_ = sess.Close()
				return
			}
		}
		if int(sessionStreams.Add(1)) > maxStr {
			sessionStreams.Add(-1)
			_ = stream.Close()
			continue
		}
		s.activeStreams.Add(1)
		go handleYamuxStream(stream, allowPrivate, blockedDomains, blockedCIDRs, blockedPorts, udpTimeout, func() {
			sessionStreams.Add(-1)
			s.activeStreams.Add(-1)
		})
	}
}

func (s *EdgeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.RLock()
	rp := s.reverseProxy
	relayURL := s.relayURL
	allowPrivate := s.cfg.AllowPrivate
	blockedDomains := append([]string(nil), s.cfg.BlockedDomains...)
	blockedCIDRs := append([]*net.IPNet(nil), s.blockedNets...)
	blockedPorts := append([]uint16(nil), s.cfg.BlockedPorts...)
	rateLimit := s.cfg.RateLimitPerMin
	tuning := s.cfg.Transport
	s.cfgMu.RUnlock()

	// Приоритетный транспорт VSM: XHTTP over HTTP/2 (работает и напрямую по h2, и за Nginx reverse proxy)
	if r.Method == http.MethodPost && s.matchXHTTPPath(r.URL.Path) {
		// packet-up режим: {prefix}{channel}/{sid}/{seq}.ts — 4 сегмента пути вместо 2 (stream-one).
		if channel, sidHex, seq, ok := proto.ParsePacketPostPath(r.URL.Path, s.xhttpPathPrefix); ok {
			s.handlePacketUpPOST(w, r, rp, sidHex, seq, channel)
			return
		}
		s.handleXHTTP(w, r, rp, allowPrivate, blockedDomains, blockedCIDRs, blockedPorts, rateLimit, tuning)
		return
	}

	// packet-up downlink: длинный GET {prefix}{channel}/{sid}.ts?o={offset}&k={token}
	if r.Method == http.MethodGet && s.matchXHTTPPath(r.URL.Path) {
		if channel, sidHex, ok := proto.ParsePacketGetPath(r.URL.Path, s.xhttpPathPrefix); ok {
			s.handlePacketUpGET(w, r, rp, sidHex, channel)
			return
		}
	}

	if !s.matchWSPath(r.URL.Path) || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		s.decoyHits.Add(1)
		rp.ServeHTTP(w, r)
		return
	}

	clientIP := clientIPFromRequest(r)
	if !s.limiter.Allow(clientIP, rateLimit) {
		s.probesBlocked.Add(1)
		s.AddLog("SEC", "AUTH", clientIP, "", "Rate limit exceeded on WS upgrade")
		rp.ServeHTTP(w, r)
		return
	}

	ws, err := s.wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		s.probesBlocked.Add(1)
		return
	}

	hsTimeout := tuning.HandshakeTimeoutSec
	if hsTimeout <= 0 {
		hsTimeout = 15
	}
	// Защита от OOM DoS до аутентификации: handshake-пакет не превышает 512 байт.
	ws.SetReadLimit(4096)
	_ = ws.SetReadDeadline(time.Now().Add(time.Duration(hsTimeout) * time.Second))
	msgType, firstPayload, err := ws.ReadMessage()
	_ = ws.SetReadDeadline(time.Time{})
	if err != nil {
		_ = ws.Close()
		return
	}

	if msgType == websocket.TextMessage {
		ws.SetReadLimit(256 * 1024)
		proxyChatToRelay(ws, r, relayURL, firstPayload)
		return
	}
	if msgType != websocket.BinaryMessage {
		s.probesBlocked.Add(1)
		antiProbeJitterDelay()
		_ = ws.Close()
		return
	}

	keys, ackPacket, err := proto.VerifyClientHandshake(firstPayload, s.serverPriv, s.userReg, s.nonceCache)
	if err != nil {
		s.handshakesFail.Add(1)
		s.probesBlocked.Add(1)
		s.AddLog("SEC", "AUTH", clientIP, "", fmt.Sprintf("Rejected handshake: %v", err))
		antiProbeJitterDelay()
		_ = ws.Close()
		return
	}

	uc := s.getOrCreateUserCounters(keys.UserName)
	var sessionStreams atomic.Int32
	sessID := fmt.Sprintf("vsm-%d", s.sessSeq.Add(1))
	ls := &liveSession{
		id:          sessID,
		user:        keys.UserName,
		ip:          clientIP,
		connectedAt: time.Now().Unix(),
		streams:     &sessionStreams,
		closeFn:     func() { _ = ws.Close() },
	}

	// Атомарная проверка лимитов и резервация слота под liveSessMu устраняет TOCTOU-гонку.
	s.liveSessMu.Lock()
	if uk, ok := s.userReg.Get(keys.UserName); ok {
		if uk.MaxSessions > 0 && int(uc.activeSessions.Load()) >= uk.MaxSessions {
			s.liveSessMu.Unlock()
			s.handshakesFail.Add(1)
			s.AddLog("WARN", "ACL", clientIP, keys.UserName, fmt.Sprintf("Max sessions limit reached (%d)", uk.MaxSessions))
			antiProbeJitterDelay()
			_ = ws.Close()
			return
		}
		if uk.TrafficLimitBytes > 0 && (uc.bytesUp.Load()+uc.bytesDown.Load()) >= uk.TrafficLimitBytes {
			s.liveSessMu.Unlock()
			s.handshakesFail.Add(1)
			s.AddLog("WARN", "ACL", clientIP, keys.UserName, "Traffic quota exceeded")
			antiProbeJitterDelay()
			_ = ws.Close()
			return
		}
	}
	if tuning.MaxGlobalSessions > 0 && int(s.activeSessions.Load()) >= tuning.MaxGlobalSessions {
		s.liveSessMu.Unlock()
		s.handshakesFail.Add(1)
		s.AddLog("WARN", "ACL", clientIP, keys.UserName, fmt.Sprintf("Global max sessions reached (%d)", tuning.MaxGlobalSessions))
		antiProbeJitterDelay()
		_ = ws.Close()
		return
	}
	s.liveSess[sessID] = ls
	s.activeSessions.Add(1)
	uc.activeSessions.Add(1)
	s.liveSessMu.Unlock()

	defer func() {
		s.liveSessMu.Lock()
		delete(s.liveSess, sessID)
		s.liveSessMu.Unlock()
		s.activeSessions.Add(-1)
		uc.activeSessions.Add(-1)
		uc.lastSeen.Store(time.Now().Unix())
		s.AddLog("INFO", "AUTH", clientIP, keys.UserName, fmt.Sprintf("VSM tunnel closed (%s)", sessID))
	}()

	// Отправляем ackPacket ДО запуска NewAEADWSConn (и его горутины runJitterHeartbeat),
	// исключая гонку конкурентной записи в gorilla/websocket.
	_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := ws.WriteMessage(websocket.BinaryMessage, ackPacket); err != nil {
		_ = ws.Close()
		return
	}
	_ = ws.SetWriteDeadline(time.Time{})

	aeadConn := proto.NewAEADWSConn(ws, false, keys)
	s.liveSessMu.Lock()
	ls.closeFn = func() { _ = aeadConn.Close() }
	s.liveSessMu.Unlock()

	s.handshakesOK.Add(1)
	uc.lastSeen.Store(time.Now().Unix())
	uc.lastIP.Store(clientIP)
	s.AddLog("INFO", "AUTH", clientIP, keys.UserName, fmt.Sprintf("VSM tunnel established (%s)", sessID))

	aeadConn.SetTrafficHook(func(sent, recv int64) {
		if sent > 0 {
			s.totalDnBytes.Add(sent)
			uc.bytesDown.Add(sent)
			ls.bytesDown.Add(sent)
		}
		if recv > 0 {
			s.totalUpBytes.Add(recv)
			uc.bytesUp.Add(recv)
			ls.bytesUp.Add(recv)
		}
		now := time.Now().Unix()
		uc.lastSeen.Store(now)
		// Мгновенная отсечка активной сессии при превышении квоты трафика, отключении или истечении срока.
		if uk, ok := s.userReg.Get(keys.UserName); !ok || !uk.Enabled ||
			(uk.ExpiresAt > 0 && now > uk.ExpiresAt) ||
			(uk.TrafficLimitBytes > 0 && (uc.bytesUp.Load()+uc.bytesDown.Load()) >= uk.TrafficLimitBytes) {
			go func() { _ = aeadConn.Close() }()
		}
	})

	winMB := tuning.YamuxWindowMB
	if winMB <= 0 {
		winMB = 16
	}
	maxStr := tuning.MaxStreamsPerSession
	if maxStr <= 0 {
		maxStr = MaxStreamsPerSession
	}
	udpTimeout := tuning.UDPSessionTimeoutSec
	if udpTimeout <= 0 {
		udpTimeout = 90
	}

	ymCfg := yamux.DefaultConfig()
	// Отключаем периодический yamux keepalive (устраняет 47-секундный пик в простое — живучесть держит рандомный jitterHeartbeat)
	ymCfg.EnableKeepAlive = false
	ymCfg.ConnectionWriteTimeout = 30 * time.Second
	ymCfg.MaxStreamWindowSize = uint32(winMB) * 1024 * 1024
	ymCfg.AcceptBacklog = 1024
	ymCfg.LogOutput = io.Discard

	sess, err := yamux.Server(aeadConn, ymCfg)
	if err != nil {
		_ = aeadConn.Close()
		return
	}
	defer sess.Close()

	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			return
		}
		if uk, ok := s.userReg.Get(keys.UserName); ok {
			if !uk.Enabled || (uk.ExpiresAt > 0 && time.Now().Unix() > uk.ExpiresAt) ||
				(uk.TrafficLimitBytes > 0 && (uc.bytesUp.Load()+uc.bytesDown.Load()) >= uk.TrafficLimitBytes) {
				_ = stream.Close()
				_ = sess.Close()
				return
			}
		}
		if int(sessionStreams.Add(1)) > maxStr {
			sessionStreams.Add(-1)
			_ = stream.Close()
			continue
		}
		s.activeStreams.Add(1)
		go handleYamuxStream(stream, allowPrivate, blockedDomains, blockedCIDRs, blockedPorts, udpTimeout, func() {
			sessionStreams.Add(-1)
			s.activeStreams.Add(-1)
		})
	}
}

func handleYamuxStream(stream net.Conn, allowPrivate bool, blockedDomains []string, blockedCIDRs []*net.IPNet, blockedPorts []uint16, udpTimeoutSec int, onDone func()) {
	defer func() {
		_ = stream.Close()
		if onDone != nil {
			onDone()
		}
	}()

	_ = stream.SetReadDeadline(time.Now().Add(15 * time.Second))
	cmd, host, port, err := proto.ReadStreamHeader(stream)
	_ = stream.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}

	switch cmd {
	case proto.CmdTCP:
		target, err := dialTargetTCP(host, port, allowPrivate, blockedDomains, blockedCIDRs, blockedPorts)
		if err != nil {
			return
		}
		proto.RelayBiDi(stream, target)

	case proto.CmdUDP:
		udpConn, err := dialTargetUDP(host, port, allowPrivate, blockedDomains, blockedCIDRs, blockedPorts)
		if err != nil {
			return
		}
		defer udpConn.Close()

		udpDur := time.Duration(udpTimeoutSec) * time.Second
		done := make(chan struct{}, 2)
		go func() {
			defer func() { done <- struct{}{} }()
			bufPtr := udpBufPool.Get().(*[]byte)
			defer udpBufPool.Put(bufPtr)
			buf := *bufPtr
			var lenBuf [2]byte
			for {
				_ = stream.SetReadDeadline(time.Now().Add(udpDur))
				if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lenBuf[:]))
				if n == 0 {
					continue
				}
				if _, err := io.ReadFull(stream, buf[:n]); err != nil {
					return
				}
				_ = udpConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if _, err := udpConn.Write(buf[:n]); err != nil {
					return
				}
			}
		}()

		go func() {
			defer func() { done <- struct{}{} }()
			bufPtr := udpBufPool.Get().(*[]byte)
			defer udpBufPool.Put(bufPtr)
			buf := *bufPtr
			var hdr [2]byte
			for {
				_ = udpConn.SetReadDeadline(time.Now().Add(udpDur))
				n, err := udpConn.Read(buf)
				if err != nil {
					return
				}
				binary.BigEndian.PutUint16(hdr[:], uint16(n))
				_ = stream.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if _, err := stream.Write(hdr[:]); err != nil {
					return
				}
				if _, err := stream.Write(buf[:n]); err != nil {
					return
				}
			}
		}()

		<-done
		_ = udpConn.Close()
		_ = stream.Close()
		<-done
	}
}

func proxyChatToRelay(clientWS *websocket.Conn, r *http.Request, relayURL *url.URL, firstText []byte) {
	defer clientWS.Close()

	scheme := "ws"
	if relayURL.Scheme == "https" {
		scheme = "wss"
	}
	targetURL := fmt.Sprintf("%s://%s%s", scheme, relayURL.Host, r.URL.RequestURI())
	hdr := http.Header{}
	if ua := r.Header.Get("User-Agent"); ua != "" && !strings.Contains(strings.ToLower(ua), "go-http") {
		hdr.Set("User-Agent", ua)
	} else {
		hdr.Set("User-Agent", camouflage.DefaultUA)
	}
	if ck := r.Header.Get("Cookie"); ck != "" {
		hdr.Set("Cookie", ck)
	}

	upWS, resp, err := websocket.DefaultDialer.Dial(targetURL, hdr)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return
	}
	defer upWS.Close()
	upWS.SetReadLimit(256 * 1024)

	if len(firstText) > 0 {
		if err := upWS.WriteMessage(websocket.TextMessage, firstText); err != nil {
			return
		}
	}

	errCh := make(chan error, 2)
	pipe := func(dst, src *websocket.Conn) {
		for {
			mt, msg, err := src.ReadMessage()
			if err != nil {
				errCh <- err
				return
			}
			if err := dst.WriteMessage(mt, msg); err != nil {
				errCh <- err
				return
			}
		}
	}
	go pipe(upWS, clientWS)
	go pipe(clientWS, upWS)
	<-errCh
	_ = clientWS.Close()
	_ = upWS.Close()
	<-errCh
}

// NewEdgeHandler возвращает готовый http.Handler для встраивания серверной части в любой HTTP/TLS сервер.
func NewEdgeHandler(cfg ServerConfig) (http.Handler, error) {
	return NewEdgeServer(cfg)
}
