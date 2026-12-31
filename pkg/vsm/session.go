package vsm

// Единый lifecycle аутентифицированной сессии EdgeServer — общий для всех трёх
// транспортов (WS, XHTTP stream-one, XHTTP packet-up). До выделения этого файла
// логика резервации слота, проверки лимитов, хука трафика, мгновенного kick по
// квоте и accept-loop yamux была продублирована в 3 местах и расходилась в
// деталях: packet-up не проверял MaxGlobalSessions (TOCTOU между проверкой и
// регистрацией) и не имел мгновенной отсечки по квоте трафика.
//
// Порядок жизни сессии:
//  1. admitSession — атомарная (под одной блокировкой liveSessMu) проверка
//     лимитов пользователя и глобального лимита + резервация слота.
//  2. bindCloser — регистрация «полного» closer-а транспортного соединения.
//  3. trafficHook — учёт трафика и мгновенная отсечка при превышении квоты /
//     отключении пользователя / истечении срока.
//  4. serveYamuxStreams — общий accept-loop yamux с проверкой лимита потоков.
//  5. release — идемпотентная очистка (реестр, счётчики, лог) при завершении.

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
)

// vsmSession — зарезервированный слот аутентифицированной сессии в liveSess.
type vsmSession struct {
	s           *EdgeServer
	id          string
	user        string
	ip          string
	logKind     string // метка транспорта для логов: "tunnel" | "XHTTP/H2 tunnel" | "packet-up session"
	uc          *userCounters
	connectedAt int64

	streams   atomic.Int32
	bytesUp   atomic.Int64
	bytesDown atomic.Int64

	closeOnce sync.Once
	closeFn   func() // пишется и читается под liveSessMu
}

type admitDeny int

const (
	admitOK admitDeny = iota
	admitUserSessions
	admitUserQuota
	admitUserDisabled
	admitGlobalLimit
	admitDraining
	admitIPLimit
)

// admitSession атомарно проверяет лимиты и резервирует слот сессии.
// Возврат nil означает отказ (deny-код объясняет причину); вызывающий транспорт
// сам решает, как ответить клиенту (503 / close / decoy) и логирует отказ.
// Первоначальный closer закрывает ещё не привязанное транспортное соединение
// (например, отменяет request context); bindCloser заменяет его после создания
// AEAD-обёртки. Всё под одной блокировкой — TOCTOU-гонка между проверкой
// лимита и регистрацией невозможна.
func (s *EdgeServer) admitSession(id, user, ip, logKind string, initialClose func()) (*vsmSession, admitDeny) {
	// Draining: новые сессии отклоняются до проверки лимитов, живые не трогаются.
	if s.draining.Load() {
		s.denyLog(transportKindFromLogKind(logKind), ip, user, admitDraining)
		s.handshakesFail.Add(1)
		return nil, admitDraining
	}
	uc := s.getOrCreateUserCounters(user)
	uc.lastSeen.Store(time.Now().Unix())
	uc.lastIP.Store(ip)

	// V5 анти-слив: лимит уникальных подсетей за скользящие 10 минут.
	// Трекер читается под cfgMu.RLock: UpdateConfig (hot-reload) может
	// параллельно заменить/обнулить его — прямой доступ был бы гонкой данных.
	s.cfgMu.RLock()
	tracker := s.ipTracker
	s.cfgMu.RUnlock()
	if tracker != nil && !tracker.Allow(user, ip, time.Now()) {
		s.ipLimitReject.Add(1)
		s.denyLog(transportKindFromLogKind(logKind), ip, user, admitIPLimit)
		s.handshakesFail.Add(1)
		return nil, admitIPLimit
	}

	v := &vsmSession{
		s:           s,
		id:          id,
		user:        user,
		ip:          ip,
		logKind:     logKind,
		uc:          uc,
		connectedAt: time.Now().Unix(),
		closeFn:     initialClose,
	}

	deny := admitOK
	s.liveSessMu.Lock()
	if uk, ok := s.userReg.Get(user); ok {
		switch {
		case !uk.Enabled:
			deny = admitUserDisabled
		case uk.ExpiresAt > 0 && time.Now().Unix() > uk.ExpiresAt:
			deny = admitUserDisabled
		case uk.MaxSessions > 0 && int(uc.activeSessions.Load()) >= uk.MaxSessions:
			deny = admitUserSessions
		case uk.TrafficLimitBytes > 0 && (uc.bytesUp.Load()+uc.bytesDown.Load()) >= uk.TrafficLimitBytes:
			deny = admitUserQuota
		}
	}
	if deny == admitOK {
		tuning := s.tuningLocked()
		if tuning.MaxGlobalSessions > 0 && int(s.activeSessions.Load()) >= tuning.MaxGlobalSessions {
			deny = admitGlobalLimit
		}
	}
	if deny != admitOK {
		s.liveSessMu.Unlock()
		s.handshakesFail.Add(1)
		return nil, deny
	}
	s.liveSess[id] = &liveSession{
		id:          v.id,
		user:        v.user,
		ip:          v.ip,
		connectedAt: v.connectedAt,
		streams:     &v.streams,
		bytesUp:     &v.bytesUp,
		bytesDown:   &v.bytesDown,
		closeFn:     func() { v.close() },
		kind:        transportKindFromLogKind(logKind),
	}
	s.activeSessions.Add(1)
	uc.activeSessions.Add(1)
	s.liveSessMu.Unlock()
	return v, admitOK
}

// bindCloser заменяет первоначальный closer на полный closer транспортного соединения.
func (v *vsmSession) bindCloser(fn func()) {
	v.s.liveSessMu.Lock()
	v.closeFn = fn
	v.s.liveSessMu.Unlock()
}

// close идемпотентно закрывает транспортное соединение сессии (kick/квота/закрытие).
func (v *vsmSession) close() {
	v.closeOnce.Do(func() {
		v.s.liveSessMu.RLock()
		fn := v.closeFn
		v.s.liveSessMu.RUnlock()
		if fn != nil {
			fn()
		}
	})
}

// release идемпотентно убирает сессию из реестра и опускает счётчики.
func (v *vsmSession) release() {
	v.s.liveSessMu.Lock()
	delete(v.s.liveSess, v.id)
	v.s.liveSessMu.Unlock()
	v.s.activeSessions.Add(-1)
	v.uc.activeSessions.Add(-1)
	v.uc.lastSeen.Store(time.Now().Unix())
	v.s.AddLog("INFO", "AUTH", v.ip, v.user, fmt.Sprintf("VSM %s closed (%s)", v.logKind, v.id))
}

// established фиксирует успешное поднятие туннеля (телеметрия + лог).
func (v *vsmSession) established() {
	v.s.handshakesOK.Add(1)
	v.uc.lastSeen.Store(time.Now().Unix())
	v.uc.lastIP.Store(v.ip)
	v.s.AddLog("INFO", "AUTH", v.ip, v.user, fmt.Sprintf("VSM %s established (%s)", v.logKind, v.id))
}

// trafficHook — общий хук учёта трафика: суммарные и пользовательские счётчики,
// lastSeen/lastIP и мгновенная отсечка соединения при превышении квоты трафика,
// отключении пользователя или истечении срока (sent — сервер->клиент, recv — клиент->сервер).
func (s *EdgeServer) trafficHook(v *vsmSession, closer func()) func(sent, recv int64) {
	return func(sent, recv int64) {
		if sent > 0 {
			s.totalDnBytes.Add(sent)
			v.uc.bytesDown.Add(sent)
			v.bytesDown.Add(sent)
		}
		if recv > 0 {
			s.totalUpBytes.Add(recv)
			v.uc.bytesUp.Add(recv)
			v.bytesUp.Add(recv)
		}
		now := time.Now().Unix()
		v.uc.lastSeen.Store(now)
		if uk, ok := s.userReg.Get(v.user); !ok || !uk.Enabled ||
			(uk.ExpiresAt > 0 && now > uk.ExpiresAt) ||
			(uk.TrafficLimitBytes > 0 && (v.uc.bytesUp.Load()+v.uc.bytesDown.Load()) >= uk.TrafficLimitBytes) {
			// Мгновенная отсечка активной сессии (kick не блокирует трафик-путь).
			go func() {
				v.closeOnce.Do(func() { closer(); v.s.AddLog("WARN", "ACL", v.ip, v.user, "session terminated: quota/user state") })
			}()
		}
	}
}

// tuningLocked возвращает срез TransportTuning под cfgMu (копию).
func (s *EdgeServer) tuningLocked() TransportTuning {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg.Transport
}

// aclSnapshot — снимок ACL-конфига на момент старта сессии (иммунитет к hot-reload гонкам).
type aclSnapshot struct {
	allowPrivate   bool
	blockedDomains []string
	blockedCIDRs   []*net.IPNet
	blockedPorts   []uint16
}

func (s *EdgeServer) aclSnapshot() aclSnapshot {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return aclSnapshot{
		allowPrivate:   s.cfg.AllowPrivate,
		blockedDomains: append([]string(nil), s.cfg.BlockedDomains...),
		blockedCIDRs:   append([]*net.IPNet(nil), s.blockedNets...),
		blockedPorts:   append([]uint16(nil), s.cfg.BlockedPorts...),
	}
}

// yamuxTunables — числа для accept-loop, с дефолтами.
type yamuxTunables struct {
	winMB      int
	maxStreams int
	udpTimeout int
}

func resolveYamuxTunables(t TransportTuning) yamuxTunables {
	tu := yamuxTunables{
		winMB:      t.YamuxWindowMB,
		maxStreams: t.MaxStreamsPerSession,
		udpTimeout: t.UDPSessionTimeoutSec,
	}
	if tu.winMB <= 0 {
		tu.winMB = 16
	}
	if tu.maxStreams <= 0 {
		tu.maxStreams = MaxStreamsPerSession
	}
	if tu.udpTimeout <= 0 {
		tu.udpTimeout = 90
	}
	return tu
}

// yamuxServerConfig — единый конфиг yamux.Server для всех транспортов:
// без периодического keepalive (живучесть держит рандомный jitterHeartbeat).
func yamuxServerConfig(winMB int) *yamux.Config {
	ymCfg := yamux.DefaultConfig()
	ymCfg.EnableKeepAlive = false
	ymCfg.ConnectionWriteTimeout = 30 * time.Second
	ymCfg.MaxStreamWindowSize = uint32(winMB) * 1024 * 1024
	ymCfg.AcceptBacklog = 1024
	ymCfg.LogOutput = io.Discard
	return ymCfg
}

// serveYamuxStreams — общий accept-loop yamux для всех трёх транспортов.
// Проверяет состояние пользователя перед каждым стримом (квота/отключение),
// лимит потоков на сессию и передаёт стримы в handleYamuxStream. Блокируется
// до закрытия yamux-сессии; onDone вызывается ровно один раз при завершении.
func (s *EdgeServer) serveYamuxStreams(ysess *yamux.Session, user string, v *vsmSession, acl aclSnapshot, tu yamuxTunables, onDone func()) {
	if onDone != nil {
		defer onDone()
	}
	for {
		stream, err := ysess.AcceptStream()
		if err != nil {
			return
		}
		if uk, ok := s.userReg.Get(user); ok {
			if !uk.Enabled || (uk.ExpiresAt > 0 && time.Now().Unix() > uk.ExpiresAt) ||
				(uk.TrafficLimitBytes > 0 && (v.uc.bytesUp.Load()+v.uc.bytesDown.Load()) >= uk.TrafficLimitBytes) {
				_ = stream.Close()
				_ = ysess.Close()
				return
			}
		}
		if int(v.streams.Add(1)) > tu.maxStreams {
			v.streams.Add(-1)
			_ = stream.Close()
			continue
		}
		s.activeStreams.Add(1)
		go s.handleYamuxStream(stream, user, acl, tu, func() {
			v.streams.Add(-1)
			s.activeStreams.Add(-1)
		})
	}
}

// denyLog — единый формат лога отказа в допуске сессии.
func (s *EdgeServer) denyLog(transport string, ip, user string, deny admitDeny) {
	msg := map[admitDeny]string{
		admitUserSessions: "Max sessions limit reached",
		admitUserQuota:    "Traffic quota exceeded",
		admitUserDisabled: "User disabled or expired",
		admitGlobalLimit:  "Global max sessions reached",
		admitDraining:     "Server draining: new sessions rejected",
		admitIPLimit:      "Unique subnets limit reached (anti-sharing)",
	}[deny]
	s.AddLog("WARN", "ACL", ip, user, fmt.Sprintf("%s: %s", transport, msg))
}

// denyRespondWS — WS-транспорт: молча закрыть соединение после анти-пробной паузы.
func denyRespondWS(s *EdgeServer, ip, user string, deny admitDeny, wsClose func()) {
	s.denyLog("WS", ip, user, deny)
	antiProbeJitterDelay()
	wsClose()
}

// denyRespondHTTP — XHTTP stream-one: синтетический 503 (как живой origin под нагрузкой).
func denyRespondHTTP(s *EdgeServer, transport string, ip, user string, deny admitDeny, w http.ResponseWriter) {
	s.denyLog(transport, ip, user, deny)
	antiProbeJitterDelay()
	http.Error(w, "service unavailable", http.StatusServiceUnavailable)
}

// runYamuxServerOnConn — общая обвязка: поднять yamux.Server поверх AEAD-конна,
// привязать closer, отдать accept-loop. Возвращает ошибку только от yamux.Server.
func (s *EdgeServer) runYamuxServerOnConn(conn net.Conn, user string, v *vsmSession, acl aclSnapshot, tu yamuxTunables, ysessOut func(*yamux.Session)) {
	ysess, err := yamux.Server(&downlinkWriter{Conn: conn}, yamuxServerConfig(tu.winMB))
	if err != nil {
		_ = conn.Close()
		return
	}
	if ysessOut != nil {
		ysessOut(ysess)
	}
	defer ysess.Close()
	s.serveYamuxStreams(ysess, user, v, acl, tu, nil)
}
