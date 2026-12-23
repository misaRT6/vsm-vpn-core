package vsm

// Server-side packet-up transport (xhttpMode "packet-up").
//
// Uplink: серия независимых HTTP/2 POST {prefix}{channel}/{sid}/{seq}.ts?a={ackSeq}
// с телом [4B BE sealedLen][sealed]. Первый пакет (seq=0) несёт обычный
// VerifyClientHandshake-пакет и проходит O(1)-аутентификацию с NonceCache.
//
// Downlink: длинный GET {prefix}{channel}/{sid}.ts?o={offset}&k={token}
// с Content-Type video/mp2t; сервер шлёт AEAD-кадры из кольцевого буфера
// и сам аккуратно закрывает GET через 75–90 c (до 100s таймаута Cloudflare).
//
// Ядро транспорта — packetServerConn: виртуальный дуплексный net.Conn поверх
// reorder-буфера (чтение uplink) и DownlinkRing (запись downlink). yamux.Server
// работает поверх него как поверх обычного соединения, поэтому переоткрытие GET
// ничего в yamux-сессии не меняет (Zero-Drop Resumption).
//
// Все невалидные GET/POST прозрачно проксируются на сайт-приманку через
// существующий reverseProxy (ни один посторонний запрос не получает 403/500).

import (
	"bytes"
	"context"
	"crypto/cipher"
	cryptorand "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"

	"vsm-core/pkg/proto"
)

const (
	// packetDownlinkLifetimeMin/Max — срок жизни одного GET (45–55 c: укладывается в 60s
	// origin read timeout Яндекс CDN / Gcore, CDNvideo, cdnnow! и 100s Cloudflare / TurboFlair).
	packetDownlinkLifetimeMin = 45 * time.Second
	packetDownlinkLifetimeMax = 55 * time.Second

	// packetStallTimeout — таймаут на застрявший пакет в reorder-окне сервера.
	packetStallTimeout = 8 * time.Second

	// packetPOSTMaxBody — жёсткий лимит тела POST (256 КБ чанк + AEAD overhead + запас).
	packetPOSTMaxBody = proto.PacketMaxChunkSize + 4096

	// packetSessionIdleTTL — сколько сессия живёт без новых пакетов (сек).
	packetSessionIdleTTL = 120 * time.Second
)

// packetSession — серверное состояние packet-up сессии, привязанное к случайному sid.
// IP клиента сознательно НЕ привязывается: при смене сети (Wi-Fi ↔ 4G) GET/POST
// с того же sid и валидным AEAD продолжают обслуживаться (Zero-Drop Resumption).
type packetSession struct {
	sid       [proto.PacketSIDLen]byte
	sidHex    string
	user      string
	createdIP string

	keys    *proto.SessionKeys // C2S — расшифровка uplink, S2C — шифрование downlink
	ring    *proto.DownlinkRing
	reorder *proto.ReorderBuffer

	vconn *packetServerConn

	lastSeen  atomic.Int64 // unix sec последней активности
	closeOnce sync.Once
	closeFn   func() // полная остановка (регистрация в liveSess)
}

func (ps *packetSession) touch() {
	ps.lastSeen.Store(time.Now().Unix())
}

func (ps *packetSession) close() {
	ps.closeOnce.Do(func() {
		if ps.closeFn != nil {
			ps.closeFn()
		}
		// Останавливаем watchdog reorder-буфера (иначе утечка горутины на сессию).
		ps.reorder.Close()
	})
}

type packetSessionRegistry struct {
	mu    sync.RWMutex
	bySID map[[proto.PacketSIDLen]byte]*packetSession
}

func newPacketSessionRegistry() *packetSessionRegistry {
	return &packetSessionRegistry{bySID: make(map[[proto.PacketSIDLen]byte]*packetSession)}
}

func (r *packetSessionRegistry) get(sid [proto.PacketSIDLen]byte) *packetSession {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.bySID[sid]
}

func (r *packetSessionRegistry) add(ps *packetSession) {
	r.mu.Lock()
	r.bySID[ps.sid] = ps
	r.mu.Unlock()
}

func (r *packetSessionRegistry) remove(sid [proto.PacketSIDLen]byte) {
	r.mu.Lock()
	delete(r.bySID, sid)
	r.mu.Unlock()
}

// ActivePacketSessions — число живых packet-up сессий (телеметрия, тесты на утечки).
func (s *EdgeServer) ActivePacketSessions() int64 {
	s.packetRegOnce.Do(func() { s.packetSessions = newPacketSessionRegistry() })
	s.packetSessions.mu.RLock()
	defer s.packetSessions.mu.RUnlock()
	return int64(len(s.packetSessions.bySID))
}

func (s *EdgeServer) packetReg() *packetSessionRegistry {
	s.packetRegOnce.Do(func() { s.packetSessions = newPacketSessionRegistry() })
	return s.packetSessions
}

// packetServerConn — виртуальный дуплексный net.Conn поверх packet-up транспорта.
// Read: упорядоченные uplink-чанки из reorder-канала (клиент -> сервер).
// Write: кадры в DownlinkRing (сервер -> клиенту, забираются downlink-GET-ами).
type packetServerConn struct {
	reorderOut <-chan []byte
	ring       *proto.DownlinkRing
	s2c        cipher.AEAD
	local      net.Addr
	remote     net.Addr
	writeCtx   context.Context // контекст жизни сессии (для блокирующего PushWait)

	writeSeq atomic.Uint64
	onDown   func(int64) // учёт трафика downlink

	readMu     sync.Mutex
	readRemain []byte // необработанный остаток текущего чанка

	closed   atomic.Bool
	closeCh  chan struct{}
	closeOne sync.Once
}

func newPacketServerConn(ps *packetSession, remote string, writeCtx context.Context) *packetServerConn {
	return &packetServerConn{
		reorderOut: ps.reorder.Out(),
		ring:       ps.ring,
		s2c:        ps.keys.S2C,
		local:      packetDummyAddr("packet-up-local"),
		remote:     packetDummyAddr(remote),
		writeCtx:   writeCtx,
		closeCh:    make(chan struct{}),
	}
}

// packetDummyAddr — минимальный net.Addr для виртуального конна packet-up.
type packetDummyAddr string

func (a packetDummyAddr) Network() string { return "vsm-packet" }
func (a packetDummyAddr) String() string  { return string(a) }

func (c *packetServerConn) LocalAddr() net.Addr                { return c.local }
func (c *packetServerConn) RemoteAddr() net.Addr               { return c.remote }
func (c *packetServerConn) SetDeadline(t time.Time) error      { return nil }
func (c *packetServerConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *packetServerConn) SetWriteDeadline(t time.Time) error { return nil }

func (c *packetServerConn) Close() error {
	c.closeOne.Do(func() {
		c.closed.Store(true)
		close(c.closeCh)
		c.ring.Close()
	})
	return nil
}

func (c *packetServerConn) waitClosed() <-chan struct{} { return c.closeCh }

// Read отдаёт упорядоченные данные uplink-потока.
func (c *packetServerConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for len(c.readRemain) == 0 {
		if c.closed.Load() {
			return 0, io.EOF
		}
		var (
			chunk []byte
			ok    bool
		)
		select {
		case chunk, ok = <-c.reorderOut:
			if !ok {
				return 0, io.EOF
			}
		case <-c.closeCh:
			return 0, io.EOF
		}
		c.readRemain = chunk
	}
	n := copy(p, c.readRemain)
	c.readRemain = c.readRemain[n:]
	return n, nil
}

// Write шифрует данные кадрами downlink и кладёт их в ограниченный буфер сессии.
// При переполнении буфера (клиент не подтверждает) PushWait блокируется —
// backpressure доходит до yamux и TCP-цели, кадры не теряются (Zero-Drop).
func (c *packetServerConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		if c.closed.Load() {
			return total, io.ErrClosedPipe
		}
		chunkLimit := proto.PacketChunkSize()
		chunk := p
		if len(chunk) > chunkLimit {
			chunk = chunk[:chunkLimit]
		}
		seq := c.writeSeq.Load()
		frame := proto.SealDownlinkFrame(c.s2c, seq, proto.EncodePacketPlain(chunk))
		if err := c.ring.PushWait(c.writeCtx, seq, frame); err != nil {
			return total, err
		}
		c.writeSeq.Store(seq + 1)
		total += len(chunk)
		p = p[len(chunk):]
		if c.onDown != nil {
			c.onDown(int64(len(chunk)))
		}
	}
	return total, nil
}

// servePacketDecoy восстанавливает прочитанное тело и прозрачно отдаёт запрос
// сайту-приманке (никаких 403/500 — посторонний запрос выглядит как обычный).
func (s *EdgeServer) servePacketDecoy(w http.ResponseWriter, r *http.Request, rp *httputil.ReverseProxy, consumed []byte) {
	s.decoyHits.Add(1)
	if len(consumed) > 0 {
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(consumed), r.Body))
	}
	rp.ServeHTTP(w, r)
}

// handlePacketUpPOST обрабатывает uplink-POST /{channel}/{sid}/{seq}.ts?a={ack}.
func (s *EdgeServer) handlePacketUpPOST(
	w http.ResponseWriter,
	r *http.Request,
	rp *httputil.ReverseProxy,
	sidHex string,
	seq uint64,
	channel string,
) {
	clientIP := clientIPFromRequest(r)

	// Читаем тело с жёстким лимитом (OOM-защита). На всех decoy-ветках тело
	// восстанавливается и запрос прозрачно уходит сайту-приманке.
	body, err := io.ReadAll(io.LimitReader(r.Body, packetPOSTMaxBody+1))
	if err != nil || len(body) > packetPOSTMaxBody || len(body) < 20 {
		antiProbeJitterDelay()
		s.servePacketDecoy(w, r, rp, body)
		return
	}
	sysRestore := func() { s.servePacketDecoy(w, r, rp, body) }

	var sid [proto.PacketSIDLen]byte
	sidRaw, derr := hex.DecodeString(sidHex)
	if derr != nil || len(sidRaw) != proto.PacketSIDLen {
		sysRestore()
		return
	}
	copy(sid[:], sidRaw)
	ps := s.packetReg().get(sid)

	if seq == 0 {
		s.handlePacketUpHandshake(w, r, rp, body, sid, clientIP, sysRestore)
		return
	}

	if ps == nil {
		// Неизвестный sid без валидного handshake — приманка.
		sysRestore()
		return
	}
	ps.touch()

	// Тело = [4B BE sealedLen][sealed]; отрезаем префикс длины перед OpenPacket.
	if len(body) < 4+16 {
		sysRestore()
		return
	}
	sealedLen := int(binary.BigEndian.Uint32(body[0:4]))
	if sealedLen <= 16 || sealedLen > packetPOSTMaxBody || 4+sealedLen > len(body) {
		sysRestore()
		return
	}
	sealed, aerr := proto.OpenPacket(ps.keys.C2S, proto.PacketNonceUplink, seq, body[4:4+sealedLen])
	if aerr != nil {
		// Неверный AEAD — подмена или бот DPI: прозрачная приманка.
		s.probesBlocked.Add(1)
		antiProbeJitterDelay()
		sysRestore()
		return
	}
	msgType, data, derr := proto.DecodePacketMsg(sealed)
	if derr != nil {
		sysRestore()
		return
	}
	if msgType != proto.PacketMsgData && msgType != proto.PacketMsgClose {
		sysRestore()
		return
	}

	// ack из query подтверждает получение downlink-кадров (Zero-Drop resumption).
	if a := r.URL.Query().Get("a"); a != "" {
		if ackSeq, perr := strconv.ParseUint(a, 10, 63); perr == nil {
			ps.ring.Ack(ackSeq)
		}
	}

	// Close-маркер — явный тип PacketMsgClose: однозначно при параллельных POST,
	// приходящих не по порядку (ack-only ретрансляции не мешают распознаванию).
	if msgType == proto.PacketMsgClose {
		ps.close()
	}

	ps.reorder.Push(seq, data)
	s.totalUpBytes.Add(int64(len(data)))

	// CDN-совместимый ответ: 200 c коротким mp2t-телом (как ответ HLS-энкодера).
	w.Header().Set("Content-Type", "video/mp2t")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte{0x47, 0x40, 0x00, 0x10}) // MPEG-TS sync byte заголовок
}

// handlePacketUpHandshake валидирует seq=0 POST и создаёт сессию.
func (s *EdgeServer) handlePacketUpHandshake(
	w http.ResponseWriter,
	r *http.Request,
	rp *httputil.ReverseProxy,
	body []byte,
	sid [proto.PacketSIDLen]byte,
	clientIP string,
	decoy func(),
) {
	keys, _, err := proto.VerifyClientHandshake(body, s.serverPriv, s.userReg, s.nonceCache)
	if err != nil {
		s.handshakesFail.Add(1)
		s.probesBlocked.Add(1)
		s.AddLog("SEC", "AUTH", clientIP, "", fmt.Sprintf("Rejected packet-up handshake: %v", err))
		antiProbeJitterDelay()
		decoy()
		return
	}

	uc := s.getOrCreateUserCounters(keys.UserName)

	// Квоты по общему коду live-сессий (тот же принцип, что в handleXHTTP).
	s.liveSessMu.Lock()
	if uk, ok := s.userReg.Get(keys.UserName); ok {
		if uk.MaxSessions > 0 && int(uc.activeSessions.Load()) >= uk.MaxSessions {
			s.liveSessMu.Unlock()
			s.handshakesFail.Add(1)
			s.AddLog("WARN", "ACL", clientIP, keys.UserName, "packet-up: max sessions limit reached")
			antiProbeJitterDelay()
			decoy()
			return
		}
		if uk.TrafficLimitBytes > 0 && (uc.bytesUp.Load()+uc.bytesDown.Load()) >= uk.TrafficLimitBytes {
			s.liveSessMu.Unlock()
			s.handshakesFail.Add(1)
			s.AddLog("WARN", "ACL", clientIP, keys.UserName, "packet-up: traffic quota exceeded")
			antiProbeJitterDelay()
			decoy()
			return
		}
	}
	s.liveSessMu.Unlock()

	reorder := proto.NewReorderBuffer(1, proto.MaxReorderWindow, packetStallTimeout, 512)
	ps := &packetSession{
		sid:       sid,
		sidHex:    hex.EncodeToString(sid[:]),
		user:      keys.UserName,
		createdIP: clientIP,
		keys:      keys,
		ring:      proto.NewDownlinkRing(0, proto.MaxDownlinkRingBytes),
		reorder:   reorder,
	}
	ps.lastSeen.Store(time.Now().Unix())

	vconn := newPacketServerConn(ps, clientIP, context.Background())
	ps.vconn = vconn

	// Регистрация live-сессии (панель, kick, квоты).
	sessID := fmt.Sprintf("vsm-pkt-%s", ps.sidHex[:12])
	var sessionStreams atomic.Int32
	ls := &liveSession{
		id:          sessID,
		user:        keys.UserName,
		ip:          clientIP,
		connectedAt: time.Now().Unix(),
		streams:     &sessionStreams,
	}
	ps.closeFn = func() {
		vconn.Close()
	}
	ls.closeFn = ps.close
	s.liveSessMu.Lock()
	s.liveSess[sessID] = ls
	s.liveSessMu.Unlock()
	s.activeSessions.Add(1)
	uc.activeSessions.Add(1)

	// Очистка сессии (реестр, liveSess, счётчики) выполняется в defer
	// runPacketYamuxAcceptor — при закрытии vconn/yamux, а не при возврате
	// из этого handler-a (handshake-POST отвечает немедленно).

	s.packetReg().add(ps)
	s.handshakesOK.Add(1)
	uc.lastSeen.Store(time.Now().Unix())
	uc.lastIP.Store(clientIP)
	s.AddLog("INFO", "AUTH", clientIP, keys.UserName, fmt.Sprintf("VSM packet-up session opened (%s)", sessID))

	// Учёт downlink-трафика из Write виртуального конна.
	lsRef := ls
	vconn.onDown = func(n int64) {
		s.totalDnBytes.Add(n)
		uc.bytesDown.Add(n)
		lsRef.bytesDown.Add(n)
	}

	// yamux-акцептор: живёт в фоне, пока жива packet-up сессия (переоткрытие GET-ов
	// его не касается — Zero-Drop Resumption). POST handshake отвечает сразу,
	// чтобы клиент не ждал завершения акцептора.
	winMB := s.cfg.Transport.YamuxWindowMB
	if winMB <= 0 {
		winMB = 16
	}
	maxStr := s.cfg.Transport.MaxStreamsPerSession
	if maxStr <= 0 {
		maxStr = MaxStreamsPerSession
	}
	udpTimeout := s.cfg.Transport.UDPSessionTimeoutSec
	if udpTimeout <= 0 {
		udpTimeout = 90
	}
	ymCfg := s.packetYamuxConfig(winMB)

	go s.runPacketYamuxAcceptor(ps, uc, &sessionStreams, maxStr, udpTimeout, ymCfg)

	// Ответ на handshake-POST.
	w.Header().Set("Content-Type", "video/mp2t")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte{0x47, 0x40, 0x00, 0x10})
}

// runPacketYamuxAcceptor держит yamux-сессию поверх виртуального конна до закрытия сессии.
func (s *EdgeServer) runPacketYamuxAcceptor(
	ps *packetSession,
	uc *userCounters,
	sessionStreams *atomic.Int32,
	maxStr int,
	udpTimeout int,
	ymCfg *yamux.Config,
) {
	// Полная очистка при завершении (идемпотентна — её также дергает reaper/kick).
	defer func() {
		s.packetReg().remove(ps.sid)
		sessID := fmt.Sprintf("vsm-pkt-%s", ps.sidHex[:12])
		s.liveSessMu.Lock()
		delete(s.liveSess, sessID)
		s.liveSessMu.Unlock()
		s.activeSessions.Add(-1)
		uc.activeSessions.Add(-1)
		uc.lastSeen.Store(time.Now().Unix())
		s.AddLog("INFO", "AUTH", ps.createdIP, ps.user, fmt.Sprintf("VSM packet-up session closed (%s)", sessID))
	}()

	streamSess, yerr := yamux.Server(ps.vconn, ymCfg)
	if yerr != nil {
		return
	}
	defer streamSess.Close()

	// Закрытие vconn (TTL/kick) -> закрытие yamux.
	go func() {
		<-ps.vconn.waitClosed()
		_ = streamSess.Close()
	}()

	for {
		stream, aerr := streamSess.AcceptStream()
		if aerr != nil {
			return
		}
		if uk, ok := s.userReg.Get(ps.user); ok {
			if !uk.Enabled || (uk.ExpiresAt > 0 && time.Now().Unix() > uk.ExpiresAt) ||
				(uk.TrafficLimitBytes > 0 && (uc.bytesUp.Load()+uc.bytesDown.Load()) >= uk.TrafficLimitBytes) {
				_ = stream.Close()
				_ = streamSess.Close()
				return
			}
		}
		if int(sessionStreams.Add(1)) > maxStr {
			sessionStreams.Add(-1)
			_ = stream.Close()
			continue
		}
		s.activeStreams.Add(1)
		go handleYamuxStream(stream, s.cfg.AllowPrivate, append([]string(nil), s.cfg.BlockedDomains...),
			append([]*net.IPNet(nil), s.blockedNets...), append([]uint16(nil), s.cfg.BlockedPorts...), udpTimeout, func() {
				sessionStreams.Add(-1)
				s.activeStreams.Add(-1)
			})
	}
}

// packetYamuxConfig — единый конфиг yamux для packet-up сессий.
func (s *EdgeServer) packetYamuxConfig(winMB int) *yamux.Config {
	ymCfg := yamux.DefaultConfig()
	ymCfg.EnableKeepAlive = false
	ymCfg.ConnectionWriteTimeout = 30 * time.Second
	ymCfg.MaxStreamWindowSize = uint32(winMB) * 1024 * 1024
	ymCfg.AcceptBacklog = 1024
	ymCfg.LogOutput = io.Discard
	return ymCfg
}

// packetRandInt — крипто-случайное целое в [min, max] для локальных нужд packet-up.
func packetRandInt(min, max int) int {
	if max <= min {
		return min
	}
	n, err := cryptorand.Int(cryptorand.Reader, big.NewInt(int64(max-min+1)))
	if err != nil {
		return min
	}
	return min + int(n.Int64())
}

// handlePacketUpGET обрабатывает downlink-GET /{channel}/{sid}.ts?o={offset}&k={token}.
func (s *EdgeServer) handlePacketUpGET(
	w http.ResponseWriter,
	r *http.Request,
	rp *httputil.ReverseProxy,
	sidHex string,
	channel string,
) {
	var sid [proto.PacketSIDLen]byte
	sidRaw, err := hex.DecodeString(sidHex)
	if err != nil || len(sidRaw) != proto.PacketSIDLen {
		s.decoyHits.Add(1)
		rp.ServeHTTP(w, r)
		return
	}
	copy(sid[:], sidRaw)
	ps := s.packetReg().get(sid)
	if ps == nil {
		s.decoyHits.Add(1)
		rp.ServeHTTP(w, r)
		return
	}
	ps.touch()

	q := r.URL.Query()
	offset, _ := strconv.ParseUint(q.Get("o"), 10, 63)
	token := q.Get("k")
	if !proto.VerifyPacketGETToken(ps.keys.S2C, sid, offset, token) {
		// Поддельный GET (бот/DPI) — приманка.
		s.probesBlocked.Add(1)
		antiProbeJitterDelay()
		s.servePacketDecoy(w, r, rp, nil)
		return
	}

	// Возобновлённый GET с offset=o доказывает, что клиент уже получил все кадры
	// ниже offset — освобождаем их память сразу (Zero-Drop resumption).
	ps.ring.Ack(offset)

	flusher, ok := w.(http.Flusher)
	if !ok {
		s.decoyHits.Add(1)
		rp.ServeHTTP(w, r)
		return
	}

	w.Header().Set("Content-Type", "video/mp2t")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("CDN-Cache-Control", "no-store")
	w.Header().Set("Surrogate-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	// Мягкое закрытие через 75–90 с — до 100s принудительного таймаута Cloudflare.
	lifetime := packetDownlinkLifetimeMin + time.Duration(packetRandInt(0, int((packetDownlinkLifetimeMax-packetDownlinkLifetimeMin)/time.Second)))*time.Second
	reqCtx, cancelReq := context.WithTimeout(r.Context(), lifetime)
	defer cancelReq()

	for {
		frame, ferr := ps.ring.WaitFrame(reqCtx, offset)
		if ferr != nil {
			// Таймаут жизни GET, ctx-отмена или безнадёжный разрыв — аккуратное закрытие.
			return
		}
		if _, werr := w.Write(frame); werr != nil {
			return
		}
		flusher.Flush()
		offset++
	}
}

// runPacketSessionReaper периодически закрывает неактивные packet-up сессии.
func (s *EdgeServer) runPacketSessionReaper() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopSampler:
			return
		case <-ticker.C:
		}
		now := time.Now().Unix()
		reg := s.packetReg()
		reg.mu.RLock()
		var stale []*packetSession
		for _, ps := range reg.bySID {
			if now-ps.lastSeen.Load() > int64(packetSessionIdleTTL/time.Second) {
				stale = append(stale, ps)
			}
		}
		reg.mu.RUnlock()
		for _, ps := range stale {
			ps.close()
			s.AddLog("INFO", "SYS", ps.createdIP, ps.user, "packet-up session idle timeout")
		}
	}
}
