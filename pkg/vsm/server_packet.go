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
	cryptorand "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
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
	sess      *vsmSession // единый lifecycle (kick/квота/реестр liveSess)
}

func (ps *packetSession) touch() {
	ps.lastSeen.Store(time.Now().Unix())
}

func (ps *packetSession) close() {
	ps.closeOnce.Do(func() {
		// Единый lifecycle: гасит транспортный конн и reorder одним closer-ом.
		if ps.sess != nil {
			ps.sess.close()
			return
		}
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
	reorderOut  <-chan []byte
	reorderDone <-chan struct{}
	ring        *proto.DownlinkRing
	keys        *proto.SessionKeys // S2C-шифрование downlink с учётом эпох ratchet-а
	local       net.Addr
	remote      net.Addr
	writeCtx    context.Context // контекст жизни сессии (для блокирующего PushWait)

	writeSeq atomic.Uint64
	onDown   func(int64) // учёт трафика downlink

	readMu     sync.Mutex
	readRemain []byte // необработанный остаток текущего чанка

	dlMu           sync.Mutex
	readDeadline   time.Time
	readDeadlineCh chan struct{}
	writeDeadline  time.Time

	closed   atomic.Bool
	closeCh  chan struct{}
	closeOne sync.Once
}

func newPacketServerConn(ps *packetSession, remote string, writeCtx context.Context) *packetServerConn {
	return &packetServerConn{
		reorderOut:     ps.reorder.Out(),
		reorderDone:    ps.reorder.Done(),
		ring:           ps.ring,
		keys:           ps.keys,
		local:          packetDummyAddr("packet-up-local"),
		remote:         packetDummyAddr(remote),
		writeCtx:       writeCtx,
		readDeadlineCh: make(chan struct{}),
		closeCh:        make(chan struct{}),
	}
}

// packetDummyAddr — минимальный net.Addr для виртуального конна packet-up.
type packetDummyAddr string

func (a packetDummyAddr) Network() string { return "vsm-packet" }
func (a packetDummyAddr) String() string  { return string(a) }

func (c *packetServerConn) LocalAddr() net.Addr  { return c.local }
func (c *packetServerConn) RemoteAddr() net.Addr { return c.remote }

func (c *packetServerConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	_ = c.SetWriteDeadline(t)
	return nil
}

func (c *packetServerConn) SetReadDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.readDeadline = t
	close(c.readDeadlineCh)
	c.readDeadlineCh = make(chan struct{})
	c.dlMu.Unlock()
	return nil
}

func (c *packetServerConn) SetWriteDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.writeDeadline = t
	c.dlMu.Unlock()
	return nil
}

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
		c.dlMu.Lock()
		dl := c.readDeadline
		dlCh := c.readDeadlineCh
		c.dlMu.Unlock()

		var timer *time.Timer
		var timerC <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(rem)
			timerC = timer.C
		}

		var (
			chunk []byte
			ok    bool
		)
		select {
		case chunk, ok = <-c.reorderOut:
			if timer != nil {
				timer.Stop()
			}
			if !ok {
				return 0, io.EOF
			}
		case <-dlCh:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-timerC:
			return 0, os.ErrDeadlineExceeded
		case <-c.reorderDone:
			if timer != nil {
				timer.Stop()
			}
			return 0, io.ErrUnexpectedEOF
		case <-c.closeCh:
			if timer != nil {
				timer.Stop()
			}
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
		frame := c.keys.SealDownlink(seq, proto.EncodePacketPlain(chunk))
		c.dlMu.Lock()
		wdl := c.writeDeadline
		c.dlMu.Unlock()
		pushCtx := c.writeCtx
		var pushCancel context.CancelFunc
		if !wdl.IsZero() {
			if !time.Now().Before(wdl) {
				return total, os.ErrDeadlineExceeded
			}
			pushCtx, pushCancel = context.WithDeadline(c.writeCtx, wdl)
		}
		err := c.ring.PushWait(pushCtx, seq, frame)
		if pushCancel != nil {
			pushCancel()
		}
		if err != nil {
			if !wdl.IsZero() && pushCtx.Err() == context.DeadlineExceeded {
				return total, os.ErrDeadlineExceeded
			}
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

// packetPostResponse — CDN-совместимое тело ответа на валидный uplink-POST:
// реалистичный JSON телеметрии 32–96 байт (как ответ API HLS-энкодера) вместо
// голого статуса. Анти-зондирование: ответ неотличим от легального API сайта.
func (s *EdgeServer) packetPostResponse(seq uint64) []byte {
	idLen := 4 + packetRandInt(0, 20) // 4..24 hex-символа => тело 32..96 байт
	id := make([]byte, (idLen+1)/2)
	if _, err := cryptorand.Read(id); err != nil {
		// id — косметика ответа; при отказе CSPRNG (не наблюдалось в Linux/Windows)
		// детерминированный резерв сохраняет формат и не роняет трафик-путь.
		for i := range id {
			id[i] = byte("0123456789abcdef"[i%16])
		}
	}
	body := fmt.Sprintf("{\"ok\":true,\"seq\":%d,\"ts\":%d,\"id\":\"%s\"}", seq, time.Now().Unix(), hex.EncodeToString(id)[:idLen])
	return []byte(body)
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
	// ВАЖНО: touch() ТОЛЬКО после успешной AEAD-расшифровки. touch до аутентификации
	// давал бы оракул keep-alive: зная sid (он открыт в пути URL), бот мог бы
	// вечно продлевать чужую сессию неаутентифицированными POST, минуя reaper.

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
	sealed, aerr := ps.keys.OpenUplink(seq, body[4:4+sealedLen])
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

	// Активность сессии обновляется ТОЛЬКО здесь — после успешной AEAD-расшифровки.
	// (touch до аутентификации давал бы неаутентифицированный keep-alive оракул:
	// зная открытый sid из пути URL, бот вечно продлевал бы чужую сессию мимо reaper.)
	ps.touch()

	// Учитываем пользовательский uplink-трафик ТОЛЬКО для уникальных (принятых)
	// пакетов — повторные ретраи POST не должны повторно списывать квоту.
	if accepted := ps.reorder.Push(seq, data); accepted {
		s.totalUpBytes.Add(int64(len(data)))
		if v := ps.sess; v != nil {
			v.uc.bytesUp.Add(int64(len(data)))
			v.uc.lastSeen.Store(time.Now().Unix())
			v.bytesUp.Add(int64(len(data)))
			if uk, ok := s.userReg.Get(ps.user); ok &&
				(uk.TrafficLimitBytes > 0 && (v.uc.bytesUp.Load()+v.uc.bytesDown.Load()) >= uk.TrafficLimitBytes ||
					!uk.Enabled || (uk.ExpiresAt > 0 && time.Now().Unix() > uk.ExpiresAt)) {
				ps.close()
			}
		}
	}

	// CDN-совместимый ответ: 200 с реалистичным JSON-телом (как ответ API
	// медиа-сервиса) + анти-кэш заголовки CDN.
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("CDN-Cache-Control", "no-store")
	w.Header().Set("Surrogate-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.packetPostResponse(seq))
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
	isPQ := proto.IsPQHandshakePacketLen(len(body))
	keys, _, err := proto.VerifyClientHandshake(body, s.serverPriv, s.pqPriv, s.userReg, s.nonceCache)
	if err != nil {
		s.recordHandshakeFailure(err)
		s.probesBlocked.Add(1)
		s.AddLog("SEC", "AUTH", clientIP, "", fmt.Sprintf("Rejected packet-up handshake: %v", err))
		antiProbeJitterDelay()
		decoy()
		return
	}
	if isPQ {
		s.handshakesPQOK.Add(1)
	} else {
		s.handshakesClassicOK.Add(1)
	}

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

	// Единый lifecycle: атомарная проверка лимитов (включая MaxGlobalSessions —
	// раньше packet-up её пропускал) + резервация слота без TOCTOU между
	// проверкой и регистрацией.
	sessID := fmt.Sprintf("vsm-pkt-%s", ps.sidHex[:12])
	v, deny := s.admitSession(sessID, keys.UserName, clientIP, "packet-up session", func() { _ = vconn.Close() })
	if v == nil {
		reorder.Close()
		_ = vconn.Close()
		s.denyLog("packet-up", clientIP, keys.UserName, deny)
		antiProbeJitterDelay()
		decoy()
		return
	}
	ps.sess = v
	v.bindCloser(func() {
		_ = vconn.Close()
		// Останавливаем watchdog reorder-буфера (иначе утечка горутины на сессию).
		ps.reorder.Close()
	})

	// Очистка сессии (реестр, liveSess, счётчики) выполняется в defer
	// runPacketYamuxAcceptor — при закрытии vconn/yamux, а не при возврате
	// из этого handler-a (handshake-POST отвечает немедленно).

	s.packetReg().add(ps)
	v.established()

	// Учёт downlink-трафика из Write виртуального конна + мгновенная отсечка по
	// квоте (раньше packet-up не имел kick-механики на трафик-пути).
	hook := s.trafficHook(v, func() { _ = vconn.Close() })
	vconn.onDown = func(n int64) {
		hook(n, 0)
	}

	// yamux-акцептор: живёт в фоне, пока жива packet-up сессия (переоткрытие GET-ов
	// его не касается — Zero-Drop Resumption). POST handshake отвечает сразу,
	// чтобы клиент не ждал завершения акцептора.
	tu := resolveYamuxTunables(s.tuningLocked())
	acl := s.aclSnapshot()

	go s.runPacketYamuxAcceptor(ps, v, acl, tu)

	// Ответ на handshake-POST.
	w.Header().Set("Content-Type", "video/mp2t")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte{0x47, 0x40, 0x00, 0x10})
}

// runPacketYamuxAcceptor держит yamux-сессию поверх виртуального конна до закрытия сессии.
func (s *EdgeServer) runPacketYamuxAcceptor(
	ps *packetSession,
	v *vsmSession,
	acl aclSnapshot,
	tu yamuxTunables,
) {
	// Полная очистка при завершении (идемпотентна — её также дергает reaper/kick).
	defer func() {
		ps.reorder.Close()
		_ = ps.vconn.Close()
		s.packetReg().remove(ps.sid)
		v.release()
	}()

	streamSess, yerr := yamux.Server(&downlinkWriter{Conn: ps.vconn}, yamuxServerConfig(tu.winMB))
	if yerr != nil {
		return
	}
	defer streamSess.Close()

	// Закрытие vconn (TTL/kick) -> закрытие yamux.
	go func() {
		<-ps.vconn.waitClosed()
		_ = streamSess.Close()
	}()

	s.serveYamuxStreams(streamSess, ps.user, v, acl, tu, nil)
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
	// touch() ТОЛЬКО после проверки k-токена (AEAD-производного): touch до аутентификации
	// давал бы оракул keep-alive для неаутентифицированных GET с известным sid.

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
	ps.touch()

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

	// Мягкое закрытие в пределах ротации: случайный срок в [45, PacketDownlinkMaxSec]
	// сек — до принудительных таймаутов CDN (60s origin — РФ CDN, 100s Cloudflare).
	maxSec := s.tuningLocked().PacketDownlinkMaxSec
	if maxSec <= 0 {
		maxSec = 55
	}
	if maxSec > 90 {
		maxSec = 90
	}
	minSec := 45
	if maxSec < minSec {
		minSec = maxSec
	}
	lifetime := time.Duration(minSec)*time.Second + time.Duration(packetRandInt(0, maxSec-minSec))*time.Second
	reqCtx, cancelReq := context.WithTimeout(r.Context(), lifetime)
	defer cancelReq()

	unflushed := 0
	for {
		frame, ferr := ps.ring.WaitFrame(reqCtx, offset)
		if ferr != nil {
			// Таймаут жизни GET, ctx-отмена или безнадёжный разрыв — аккуратное закрытие.
			return
		}
		if _, werr := w.Write(frame); werr != nil {
			return
		}
		offset++
		unflushed += len(frame)
		// Flush immediately before waiting for data. Batch only frames
		// already queued, with a bound on streaming latency under load.
		if unflushed >= 64<<10 || offset >= ps.ring.NextSeq() {
			flusher.Flush()
			unflushed = 0
		}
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
