package vsm

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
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
	// MetricsToken — токен авторизации GET /metrics (Authorization: Bearer).
	// Пусто — доступ только по cookie панели.
	MetricsToken string `json:"metricsToken,omitempty"`
	// VSM v5: 2FA TOTP (опционально). totpEnabled + base32-секрет;
	// QR (otpauth://) показывается в настройках панели.
	TOTPEnabled bool   `json:"totpEnabled,omitempty"`
	TOTPSecret  string `json:"totpSecret,omitempty"`
	// VSM v5: кластер — clusterRole: standalone|master|edge, clusterSecret,
	// clusterPeers (URL баз edge-узлов для master).
	ClusterRole   string   `json:"clusterRole,omitempty"`
	ClusterSecret string   `json:"clusterSecret,omitempty"`
	ClusterPeers  []string `json:"clusterPeers,omitempty"`
	// VSM v5: webhook-алерты (telegram/discord/generic, cooldown 5 мин).
	AlertWebhooks []AlertWebhook `json:"alertWebhooks,omitempty"`
	// VSM v5: зашифрованные авто-бэкапы (AES-256-GCM, scrypt от passphrase).
	BackupPassphrase    string         `json:"backupPassphrase,omitempty"`
	BackupIntervalHours int            `json:"backupIntervalHours,omitempty"`
	BackupTargets       []BackupTarget `json:"backupTargets,omitempty"`
}

// AlertWebhook — один webhook-канал алертов (telegram/discord/generic).
type AlertWebhook struct {
	Type string `json:"type"` // telegram | discord | generic
	URL  string `json:"url"`
}

// BackupTarget — опциональная отправка зашифрованного бэкапа вовне
// (telegram sendDocument или HTTP PUT на presigned S3 URL).
type BackupTarget struct {
	Kind string `json:"kind"` // "" | telegram | s3
	URL  string `json:"url"`
}

type TransportTuning struct {
	MaxStreamsPerSession int `json:"maxStreamsPerSession,omitempty"` // default 512
	MaxGlobalSessions    int `json:"maxGlobalSessions,omitempty"`    // 0 = unlimited
	YamuxKeepAliveSec    int `json:"yamuxKeepAliveSec,omitempty"`    // default 47
	YamuxWindowMB        int `json:"yamuxWindowMb,omitempty"`        // default 4
	HandshakeTimeoutSec  int `json:"handshakeTimeoutSec,omitempty"`  // default 15
	UDPSessionTimeoutSec int `json:"udpSessionTimeoutSec,omitempty"` // default 90
	// PacketDownlinkMaxSec — верхняя граница жизни downlink-GET packet-up (сек).
	// Фактический срок случаен в [45, max]; по умолчанию 45–55 c (60s origin
	// timeout Яндекс CDN / CDNvideo / cdnnow!), до 90 c под Cloudflare.
	PacketDownlinkMaxSec int `json:"packetDownlinkMaxSec,omitempty"`
}

type ClientProfileDefaults struct {
	UTLSFingerprint string `json:"utlsFingerprint,omitempty"` // chrome | firefox | safari | edge | ios | random
	PoolSize        int    `json:"poolSize,omitempty"`        // default 4
	RotationMinutes int    `json:"rotationMinutes,omitempty"` // default 45
	DoHServer       string `json:"dohServer,omitempty"`       // default https://1.1.1.1/dns-query
	EdgeIP          string `json:"edgeIp,omitempty"`
	// Transport — транспорт по умолчанию для новых профилей: "xhttp" (default) | "ws".
	Transport string `json:"transport,omitempty"`
	// XHTTPMode — режим XHTTP: "stream-one" (default) | "packet-up"
	// (packet-up — под буферизирующие CDN: Яндекс CDN / CDNvideo / TurboFlair / cdnnow! / Cloudflare).
	XHTTPMode string `json:"xhttpMode,omitempty"`
	// ShaperProfile — профиль адаптивного ML-DPI шейпера: "balanced" (default) | "off" | "stealth".
	ShaperProfile string `json:"shaperProfile,omitempty"`
	// PQPublicKey — публичный ключ ML-KEM-768 сервера (base64url) для
	// PQ-гибридного handshake; попадает в vsm:// URI (&pq=) и client.json.
	PQPublicKey string `json:"pqPublicKey,omitempty"`
	// CamouflagePresetFile — путь к JSON-пресету камуфляжа для новых профилей
	// (экспортируется в vsm:// URI (&preset=) и client.json).
	CamouflagePresetFile string `json:"camouflagePresetFile,omitempty"`
	// H3Decoy — включить HTTP/3 (QUIC) decoy в новых профилях (&h3=1, client.json).
	H3Decoy bool `json:"h3Decoy,omitempty"`
	// VSM v5: браузерный профиль (chrome133|firefox135|safari18|random),
	// ECH, domain fronting (hostHeader), MTU-хинт и фоновый chaff.
	BrowserProfile  string `json:"browserProfile,omitempty"`
	ECHEnabled      bool   `json:"echEnabled,omitempty"`
	HostHeader      string `json:"hostHeader,omitempty"`
	MtuHint         int    `json:"mtuHint,omitempty"`
	BackgroundChaff bool   `json:"backgroundChaff,omitempty"`
	// FallbackBaseURLs — резервные CDN-домены для Multi-CDN failover.
	FallbackBaseURLs []string                  `json:"fallbackBaseUrls,omitempty"`
	TLSFragment      camouflage.TLSFragConfig  `json:"tlsFragment,omitempty"`
	EcoCache         camouflage.EcoCacheConfig `json:"ecoCache,omitempty"`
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
	bytesUp     *atomic.Int64
	bytesDown   *atomic.Int64
	closeFn     func()
	// kind — транспорт сессии для метрик (ws | stream-one | packet-up).
	kind string
}

// Транспортные метки liveSession (Prometheus vsm_active_sessions{transport=...}).
const (
	liveKindWS        = "ws"
	liveKindStreamOne = "stream-one"
	liveKindPacketUp  = "packet-up"
)

// transportKindFromLogKind — сопоставление лог-метки admitSession метрике транспорта.
func transportKindFromLogKind(logKind string) string {
	switch logKind {
	case "XHTTP/H2 tunnel":
		return liveKindStreamOne
	case "packet-up session":
		return liveKindPacketUp
	default:
		return liveKindWS
	}
}

type ServerConfig struct {
	ListenAddr      string `json:"listenAddr"`
	PublicDomain    string `json:"publicDomain,omitempty"`
	RelayUpstream   string `json:"relayUpstream"`
	WSPathPrefix    string `json:"wsPathPrefix,omitempty"`    // default "/live/chat/"
	XHTTPPathPrefix string `json:"xhttpPathPrefix,omitempty"` // default "/live/hls/stream/"
	ServerPrivHex   string `json:"serverPrivHex"`
	ServerPubHex    string `json:"serverPubHex,omitempty"`
	// PQPrivateKey — seed ML-KEM-768 (base64url, crypto/mlkem) для PQ-гибридного
	// handshake X25519+ML-KEM-768. Пусто — принимаются только классические v2.
	// Сервер с настроенным ключом одновременно принимает v2 и PQ клиентов.
	PQPrivateKey string `json:"pqPrivateKey,omitempty"`
	AllowPrivate bool   `json:"allowPrivate"`
	// VSM v5: Edge AdBlock/Anti-Tracker — блокировка трекеров/рекламы до net.Dial.
	AdblockEnabled  bool   `json:"adblockEnabled,omitempty"`
	AdblockListFile string `json:"adblockListFile,omitempty"`
	// VSM v5: анти-слив — лимит уникальных подсетей (/24 IPv4, /64 IPv6) за
	// скользящие 10 минут на пользователя. 0 = лимит выключен.
	MaxUniqueIPs int `json:"maxUniqueIPs,omitempty"`
	// VSM v5: лимит устройств (HWID) на пользователя для /sub. 0 = выключен.
	MaxDevices int `json:"maxDevices,omitempty"`
	// VSM v5: server-side outbound routing — домены через SOCKS5-прокси
	// (например, локальный WARP для геоблоков). SSRF-защита сохраняется.
	OutboundRules   []OutboundRule         `json:"outboundRules,omitempty"`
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
	// V4-телеметрия (панель оператора + Prometheus /metrics).
	HandshakesPQ      int64            `json:"handshakesPq"`
	HandshakesClassic int64            `json:"handshakesClassic"`
	HandshakesReplay  int64            `json:"handshakesReplay"`
	RekeysTotal       int64            `json:"rekeysTotal"`
	UDPNATBindings    int              `json:"udpNatBindings"`
	SSRFBlocked       int64            `json:"ssrfBlocked"`
	AdblockBlocked    int64            `json:"adblockBlocked"`
	IPLimitRejected   int64            `json:"ipLimitRejected"`
	Draining          bool             `json:"draining"`
	TransportSessions map[string]int64 `json:"transportSessions"` // ws | stream-one | packet-up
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

// ssrfBlockedTotal — глобальный счётчик SSRF-блокировок ACL (телеметрия/Prometheus).
var ssrfBlockedTotal atomic.Int64

func resolveSafeIP(ctx context.Context, host string, allowPrivate bool, blockedDomains []string, blockedCIDRs []*net.IPNet) (string, error) {
	if isDomainBlocked(host, blockedDomains) {
		ssrfBlockedTotal.Add(1)
		return "", fmt.Errorf("blocked by domain acl: %s", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if !allowPrivate && isPrivateOrReservedIP(ip) {
			ssrfBlockedTotal.Add(1)
			return "", fmt.Errorf("blocked private ip: %s", host)
		}
		if isIPBlockedByCIDRs(ip, blockedCIDRs) {
			ssrfBlockedTotal.Add(1)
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
	ssrfBlockedTotal.Add(1)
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

// dialTargetTCPWithOutbound — то же с учётом outbound-правил (VSM v5):
// SSRF-проверка адресата выполняется как раньше, но соединение к проверенному
// IP может уйти через SOCKS5-прокси (геоблоки, WARP). direct — прежний путь.
func dialTargetTCPWithOutbound(ctx context.Context, r *outboundRouter, host string, port uint16, allowPrivate bool, blockedDomains []string, blockedCIDRs []*net.IPNet, blockedPorts []uint16) (net.Conn, error) {
	if isPortBlocked(port, blockedPorts) {
		return nil, fmt.Errorf("blocked port: %d", port)
	}
	ipStr, err := resolveSafeIP(ctx, host, allowPrivate, blockedDomains, blockedCIDRs)
	if err != nil {
		return nil, err
	}
	direct := func() (net.Conn, error) {
		conn, err := net.DialTimeout("tcp", proto.JoinHostPort(ipStr, port), 10*time.Second)
		if err == nil {
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
		}
		return conn, err
	}
	conn, _, err := r.dialTarget(ctx, host, port, ipStr, direct)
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
	pqPriv          *mlkem.DecapsulationKey768 // nil = PQ-handshake отключён
	userReg         *proto.UserRegistry
	nonceCache      *proto.NonceCache
	limiter         *ipRateLimiter
	udpNAT          *udpNATTable // Full-Cone NAT привязки (UDP-over-VSM)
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

	// V4-метрики (Prometheus /metrics + панель).
	handshakesClassicOK atomic.Int64
	handshakesPQOK      atomic.Int64
	handshakesReplay    atomic.Int64
	draining            atomic.Bool

	// V5-метрика: Edge AdBlock (vsm_adblock_blocked_total).
	adblock        *adblockFilter
	adblockBlocked atomic.Int64

	// V5: анти-слив (лимит уникальных подсетей) и outbound-маршрутизация.
	ipTracker     *ipLimitTracker
	ipLimitReject atomic.Int64
	outbound      *outboundRouter
	devices       *deviceRegistry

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
	var pqPriv *mlkem.DecapsulationKey768
	if cfg.PQPrivateKey != "" {
		pqPriv, err = proto.ParsePQPrivateKeyB64(cfg.PQPrivateKey)
		if err != nil {
			return nil, fmt.Errorf("invalid pqPrivateKey: %w", err)
		}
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
		pqPriv:          pqPriv,
		userReg:         userReg,
		nonceCache:      proto.NewNonceCache(),
		limiter:         newIPRateLimiter(),
		udpNAT:          newUDPNATTable(),
		startedAt:       time.Now().Unix(),
		userStats:       make(map[string]*userCounters),
		liveSess:        make(map[string]*liveSession),
		blockedNets:     parseBlockedCIDRs(cfg.BlockedCIDRs),
		history:         make([]ThroughputPoint, 0, 60),
		logs:            make([]LogEntry, 0, 256),
		stopSampler:     make(chan struct{}),
	}
	// Edge AdBlock (VSM v5): битый файл списка — ошибка запуска (не проглатываем).
	if cfg.AdblockEnabled {
		f, aerr := loadAdblockFilter(cfg.AdblockListFile)
		if aerr != nil {
			return nil, fmt.Errorf("adblockListFile: %w", aerr)
		}
		s.adblock = f
	}
	// V5: анти-слив и outbound-маршрутизация (битые правила — в лог, не в crash).
	if cfg.MaxUniqueIPs > 0 {
		s.ipTracker = newIPLimitTracker(cfg.MaxUniqueIPs)
	}
	if cfg.MaxDevices > 0 {
		s.devices = newDeviceRegistry(cfg.MaxDevices)
	}
	s.outbound = compileOutboundRouter(cfg.OutboundRules, func(format string, args ...any) {
		s.AddLog("WARN", "ACL", "", "", fmt.Sprintf(format, args...))
	})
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
	go s.runUDPNATReaper()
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
	hs := s.Handshakes()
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

		HandshakesPQ:      hs.PQOK,
		HandshakesClassic: hs.ClassicOK,
		HandshakesReplay:  hs.Replay,
		RekeysTotal:       proto.RekeyEventsTotal(),
		UDPNATBindings:    s.udpNAT.Size(),
		SSRFBlocked:       s.SSRFBlockedTotal(),
		AdblockBlocked:    s.AdblockBlockedTotal(),
		IPLimitRejected:   s.ipLimitReject.Load(),
		Draining:          s.IsDraining(),
		TransportSessions: s.transportSessionCounts(),
	}
}

// transportSessionCounts — активные сессии по транспортам (для метрик панели).
func (s *EdgeServer) transportSessionCounts() map[string]int64 {
	out := map[string]int64{"ws": 0, "stream-one": 0, "packet-up": 0}
	s.liveSessMu.RLock()
	defer s.liveSessMu.RUnlock()
	for _, ls := range s.liveSess {
		switch ls.kind {
		case liveKindWS:
			out["ws"]++
		case liveKindStreamOne:
			out["stream-one"]++
		case liveKindPacketUp:
			out["packet-up"]++
		}
	}
	return out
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
	// Edge AdBlock (VSM v5): hot-reload списка; ошибка файла не роняет reload —
	// работает предыдущий фильтр, ошибка попадает в лог сервера.
	if next.AdblockEnabled {
		if f, aerr := loadAdblockFilter(next.AdblockListFile); aerr == nil {
			s.adblock = f
		} else {
			s.AddLog("WARN", "ACL", "", "", fmt.Sprintf("adblock hot-reload failed, keeping previous list: %v", aerr))
		}
	} else {
		s.adblock = nil
	}
	// V5: анти-слив и outbound-маршрутизация (hot-reload).
	if next.MaxUniqueIPs > 0 {
		if s.ipTracker == nil || s.ipTracker.max != next.MaxUniqueIPs {
			s.ipTracker = newIPLimitTracker(next.MaxUniqueIPs)
		}
	} else {
		s.ipTracker = nil
	}
	if s.devices == nil {
		s.devices = newDeviceRegistry(next.MaxDevices)
	} else {
		// Меняем лимит без сброса уже привязанных устройств.
		s.devices.SetMax(next.MaxDevices)
	}
	s.outbound = compileOutboundRouter(next.OutboundRules, func(format string, args ...any) {
		s.AddLog("WARN", "ACL", "", "", fmt.Sprintf(format, args...))
	})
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
	rateLimit int,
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
	// Лимит достаточен для PQ-гибридного handshake (X25519+ML-KEM-768, до 1677 байт).
	if lenHdr[0] == '{' || frameLen < 64 || frameLen > 2048 {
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

	isPQ := proto.IsPQHandshakePacketLen(len(payload))
	keys, ackPacket, err := proto.VerifyClientHandshake(payload, s.serverPriv, s.pqPriv, s.userReg, s.nonceCache)
	if err != nil {
		s.recordHandshakeFailure(err)
		s.probesBlocked.Add(1)
		s.AddLog("SEC", "AUTH", clientIP, "", fmt.Sprintf("Rejected XHTTP handshake: %v", err))
		antiProbeJitterDelay()
		peeked := append(append([]byte(nil), lenHdr[:]...), payload...)
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(peeked), r.Body))
		rp.ServeHTTP(w, r)
		return
	}
	if isPQ {
		s.handshakesPQOK.Add(1)
	} else {
		s.handshakesClassicOK.Add(1)
	}

	sessID := fmt.Sprintf("vsm-h2-%d", s.sessSeq.Add(1))
	reqCtx, cancelReq := context.WithCancel(r.Context())
	defer cancelReq()

	// Единый lifecycle: атомарная проверка лимитов + резервация слота.
	v, deny := s.admitSession(sessID, keys.UserName, clientIP, "XHTTP/H2 tunnel", func() { cancelReq(); _ = r.Body.Close() })
	if v == nil {
		denyRespondHTTP(s, "XHTTP", clientIP, keys.UserName, deny, w)
		return
	}
	defer v.release()
	acl := s.aclSnapshot()
	tu := resolveYamuxTunables(s.tuningLocked())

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

	v.bindCloser(func() { _ = aeadConn.Close() })
	v.established()

	aeadConn.SetTrafficHook(s.trafficHook(v, func() { _ = aeadConn.Close() }))

	s.runYamuxServerOnConn(aeadConn, keys.UserName, v, acl, tu, nil)
}

func (s *EdgeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.RLock()
	rp := s.reverseProxy
	relayURL := s.relayURL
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
		s.handleXHTTP(w, r, rp, rateLimit)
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

	isPQ := proto.IsPQHandshakePacketLen(len(firstPayload))
	keys, ackPacket, err := proto.VerifyClientHandshake(firstPayload, s.serverPriv, s.pqPriv, s.userReg, s.nonceCache)
	if err != nil {
		s.recordHandshakeFailure(err)
		s.probesBlocked.Add(1)
		s.AddLog("SEC", "AUTH", clientIP, "", fmt.Sprintf("Rejected handshake: %v", err))
		antiProbeJitterDelay()
		_ = ws.Close()
		return
	}

	if isPQ {
		s.handshakesPQOK.Add(1)
	} else {
		s.handshakesClassicOK.Add(1)
	}

	sessID := fmt.Sprintf("vsm-%d", s.sessSeq.Add(1))

	// Единый lifecycle: атомарная проверка лимитов + резервация слота (TOCTOU невозможен).
	v, deny := s.admitSession(sessID, keys.UserName, clientIP, "tunnel", func() { _ = ws.Close() })
	if v == nil {
		denyRespondWS(s, clientIP, keys.UserName, deny, func() { _ = ws.Close() })
		return
	}
	defer v.release()
	acl := s.aclSnapshot()
	tu := resolveYamuxTunables(s.tuningLocked())

	// Отправляем ackPacket ДО запуска NewAEADWSConn (и его горутины runJitterHeartbeat),
	// исключая гонку конкурентной записи в gorilla/websocket.
	_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := ws.WriteMessage(websocket.BinaryMessage, ackPacket); err != nil {
		_ = ws.Close()
		return
	}
	_ = ws.SetWriteDeadline(time.Time{})

	aeadConn := proto.NewAEADWSConn(ws, false, keys)
	v.bindCloser(func() { _ = aeadConn.Close() })
	v.established()

	aeadConn.SetTrafficHook(s.trafficHook(v, func() { _ = aeadConn.Close() }))

	s.runYamuxServerOnConn(aeadConn, keys.UserName, v, acl, tu, nil)
}

// handleYamuxStream — маршрутизация yamux-потока: TCP-цель, legacy UDP (один
// адресат на поток) или Full-Cone NAT (host "*" — все адресаты через один
// внешний сокет, для звонков/игр/HTTP3).
func (s *EdgeServer) handleYamuxStream(stream net.Conn, user string, acl aclSnapshot, tu yamuxTunables, onDone func()) {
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
		// Edge AdBlock (VSM v5): блокировка трекера ДО net.Dial.
		if s.adblockCheck(host) {
			return
		}
		// V5: outbound-маршрутизация (SOCKS5 для геоблоков) с сохранённой SSRF-защитой.
		// Роутер читается под cfgMu.RLock: UpdateConfig (hot-reload) может
		// параллельно заменить его — прямой доступ был бы гонкой данных.
		s.cfgMu.RLock()
		router := s.outbound
		s.cfgMu.RUnlock()
		target, err := dialTargetTCPWithOutbound(context.Background(), router, host, port, acl.allowPrivate, acl.blockedDomains, acl.blockedCIDRs, acl.blockedPorts)
		if err != nil {
			return
		}
		proto.RelayBiDi(stream, target)

	case proto.CmdUDP:
		// Full-Cone NAT: host "*" — один внешний сокет на поток, мультиплексирование
		// всех адресатов с SSRF-проверкой каждого и drop-tail устаревших датаграмм.
		if host == udpFullConeHost && port == 0 {
			s.handleUDPFullCone(stream, user, acl, nil)
			return
		}
		// Edge AdBlock (VSM v5): legacy-UDP адресат тоже проверяется.
		if s.adblockCheck(host) {
			return
		}
		udpConn, err := dialTargetUDP(host, port, acl.allowPrivate, acl.blockedDomains, acl.blockedCIDRs, acl.blockedPorts)
		if err != nil {
			return
		}
		defer udpConn.Close()

		udpDur := time.Duration(tu.udpTimeout) * time.Second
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
