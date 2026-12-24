package vsm

// UDP Full-Cone NAT + fast-path (UDP-over-VSM для звонков/игр/HTTP3).
//
// Клиент открывает один yamux-поток с заголовком [CmdUDP]["*"][0] — это
// full-cone режим: сервер привязывает ВНЕШНИЙ UDP-сокет к потоку, и все
// адресаты мультиплексируются через него. Ответы с ЛЮБОГО пира (в т.ч.
// инициированные другой стороной — Full-Cone семантика NAT/STUN/WebRTC)
// возвращаются в тот же поток.
//
// Формат кадра на потоке (в обе стороны): [2B BE len][payload], где
// payload = [1B atyp][addr][2B BE port][data] — SOCKS5-совместимый UDP-заголовок.
//
// Защиты:
//   - SSRF-проверка КАЖДОГО адресата датаграммы (resolveSafeIP + ACL-снимок).
//   - Жёсткие лимиты: на пользователя и глобальный (анти-flood привязок).
//   - Idle-таймаут 60 с на NAT-привязку.
//   - Drop-tail: датаграммы старше 150 мс в очереди отбрасываются —
//     защита от Head-of-Line blocking при перегрузке голосового/игрового потока.
//   - sync.Pool буферов — fast-path без аллокаций на датаграмму.
//
// Кроссплатформенность: только net/* API, без syscall и build-тегов
// (Windows/Linux/Android arm64 gomobile).

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// udpFullConeHost — маркер full-cone режима в заголовке потока (host "*").
	udpFullConeHost = "*"

	// udpNATIdleTimeout — таймаут бездействия NAT-привязки.
	udpNATIdleTimeout = 60 * time.Second

	// udpNATStaleDatagram — максимальный возраст датаграммы в очереди (drop-tail).
	udpNATStaleDatagram = 150 * time.Millisecond

	// udpNATQueueLimit — жёсткий лимит очереди исходящих датаграмм.
	udpNATQueueLimit = 128

	// udpNATPerUserLimit — лимит внешних сокетов на пользователя (анти-flood).
	udpNATPerUserLimit = 16

	// udpNATGlobalLimit — глобальный лимит NAT-привязок на сервер.
	udpNATGlobalLimit = 4096

	// udpMaxDatagramSize — максимальный размер датаграммы.
	udpMaxDatagramSize = 65535
)

var udpNATBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, udpMaxDatagramSize+2) // +2 на len-префикс кадра
		return &b
	},
}

// udpDatagram — датаграмма в очереди drop-tail.
type udpDatagram struct {
	sentAt time.Time
	dst    *net.UDPAddr
	buf    []byte
}

// udpNATEntry — одна NAT-привязка (внешний UDP-сокет <-> yamux-поток).
type udpNATEntry struct {
	conn   *net.UDPConn
	stream net.Conn
	user   string
	key    string

	lastActive atomic.Int64 // unix nano последней активности
	writeMu    sync.Mutex   // порядок записей в поток из двух горутин
	closeOnce  sync.Once
	closeCh    chan struct{}
}

func (e *udpNATEntry) touch() {
	e.lastActive.Store(time.Now().UnixNano())
}

func (e *udpNATEntry) close() {
	e.closeOnce.Do(func() {
		close(e.closeCh)
		_ = e.conn.Close()
		_ = e.stream.Close()
	})
}

// udpNATTable — реестр NAT-привязок сервера с лимитами.
type udpNATTable struct {
	mu     sync.Mutex
	byKey  map[string]*udpNATEntry
	byUser map[string]int
}

// newUDPNATTable — конструктор реестра.
func newUDPNATTable() *udpNATTable {
	return &udpNATTable{
		byKey:  make(map[string]*udpNATEntry),
		byUser: make(map[string]int),
	}
}

// Size — число живых NAT-привязок (телеметрия/тесты на утечки).
func (t *udpNATTable) Size() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.byKey)
}

// SizeForUser — число привязок конкретного пользователя.
func (t *udpNATTable) SizeForUser(user string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.byUser[user]
}

// add резервирует привязку с проверкой лимитов (false — лимит исчерпан).
func (t *udpNATTable) add(key, user string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.byKey) >= udpNATGlobalLimit || t.byUser[user] >= udpNATPerUserLimit {
		return false
	}
	t.byKey[key] = nil // слот резервируется до успешного бинда сокета
	t.byUser[user]++
	return true
}

// put публикует готовую привязку.
func (t *udpNATTable) put(key, user string, e *udpNATEntry) {
	t.mu.Lock()
	if _, ok := t.byKey[key]; ok {
		t.byKey[key] = e
	}
	t.mu.Unlock()
}

// remove снимает привязку с учёта.
func (t *udpNATTable) remove(key, user string) {
	t.mu.Lock()
	if _, ok := t.byKey[key]; ok {
		delete(t.byKey, key)
		if t.byUser[user] > 0 {
			t.byUser[user]--
		}
	}
	t.mu.Unlock()
}

// closeIdle закрывает привязки, неактивные дольше udpNATIdleTimeout.
func (t *udpNATTable) closeIdle() {
	now := time.Now()
	t.mu.Lock()
	var stale []*udpNATEntry
	for k, e := range t.byKey {
		if e == nil {
			continue
		}
		if now.UnixNano()-e.lastActive.Load() > udpNATIdleTimeout.Nanoseconds() {
			stale = append(stale, e)
			delete(t.byKey, k)
			if t.byUser[e.user] > 0 {
				t.byUser[e.user]--
			}
		}
	}
	t.mu.Unlock()
	for _, e := range stale {
		e.close()
	}
}

// runUDPNATReaper периодически закрывает неактивные NAT-привязки.
func (s *EdgeServer) runUDPNATReaper() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopSampler:
			return
		case <-ticker.C:
			s.udpNAT.closeIdle()
		}
	}
}

// handleUDPFullCone обслуживает full-cone UDP-поток (CmdUDP, host "*").
// Блокируется до закрытия потока/сокета.
func (s *EdgeServer) handleUDPFullCone(stream net.Conn, user string, acl aclSnapshot, onDone func()) {
	defer func() {
		_ = stream.Close()
		if onDone != nil {
			onDone()
		}
	}()

	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		return
	}
	key := hex.EncodeToString(keyBytes)

	if !s.udpNAT.add(key, user) {
		// Анти-flood: лимит привязок исчерпан.
		s.AddLog("WARN", "ACL", stream.RemoteAddr().String(), user, "UDP NAT limit reached")
		return
	}
	e := &udpNATEntry{
		stream:  stream,
		user:    user,
		key:     key,
		closeCh: make(chan struct{}),
	}
	e.touch()

	udpConn, err := net.ListenUDP("udp", nil)
	if err != nil {
		s.udpNAT.remove(key, user)
		return
	}
	e.conn = udpConn
	s.udpNAT.put(key, user, e)

	// Hello-маркер v3 full-cone: len=2 меньше минимального заголовка датаграммы
	// (7 байт), поэтому с кадрами данных не спутается. Клиент по нему отличает
	// новый сервер от старого (старый мгновенно закрывает поток с host "*").
	e.writeMu.Lock()
	_, _ = stream.Write([]byte{0x00, 0x02, 0xFF, 0xFE})
	e.writeMu.Unlock()
	defer func() {
		s.udpNAT.remove(key, user)
		e.close()
	}()

	// Исходящие: поток -> drop-tail очередь -> внешний сокет.
	outQ := make(chan *udpDatagram, udpNATQueueLimit)
	queueDone := make(chan struct{})
	go func() {
		defer close(queueDone)
		for dg := range outQ {
			if time.Since(dg.sentAt) > udpNATStaleDatagram {
				// Drop-tail: устаревшая голосовая/игровая датаграмма бесполезна.
				continue
			}
			_ = udpConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, _ = udpConn.WriteToUDP(dg.buf, dg.dst)
			e.touch()
		}
	}()

	// Входящие: внешний сокет -> поток (Full-Cone: пиры с любого адреса).
	go func() {
		bufPtr := udpNATBufPool.Get().(*[]byte)
		buf := (*bufPtr)[2:] // первые 2 байта — len-префикс кадра
		defer udpNATBufPool.Put(bufPtr)
		for {
			n, peer, rerr := udpConn.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			select {
			case <-e.closeCh:
				return
			default:
			}
			e.touch()

			hdr := encodeUDPAddrHeader(peer)
			frame := make([]byte, 2+len(hdr)+n)
			binary.BigEndian.PutUint16(frame[0:2], uint16(len(hdr)+n))
			copy(frame[2:], hdr)
			copy(frame[2+len(hdr):], buf[:n])

			e.writeMu.Lock()
			_, werr := stream.Write(frame)
			e.writeMu.Unlock()
			if werr != nil {
				return
			}
		}
	}()

	// Читаем поток: [2B BE len][1B atyp][addr][2B BE port][data].
	var lenBuf [2]byte
	for {
		if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
			break
		}
		n := int(binary.BigEndian.Uint16(lenBuf[:]))
		if n == 0 {
			continue
		}
		if n > udpMaxDatagramSize {
			break
		}
		bufPtr := udpNATBufPool.Get().(*[]byte)
		buf := (*bufPtr)[:n]
		if _, err := io.ReadFull(stream, buf); err != nil {
			udpNATBufPool.Put(bufPtr)
			break
		}
		dst, data, perr := parseUDPAddrHeader(buf)
		if perr != nil {
			udpNATBufPool.Put(bufPtr)
			continue
		}
		// SSRF-проверка КАЖДОГО адресата: строгая проверка итогового IP
		// (клиент может прислать и домен — резолвим на сервере с ACL).
		ipStr, rerr := resolveSafeIP(context.Background(), dst.IP.String(), acl.allowPrivate, acl.blockedDomains, acl.blockedCIDRs)
		if rerr != nil {
			udpNATBufPool.Put(bufPtr)
			s.probesBlocked.Add(1)
			continue
		}
		finalIP := net.ParseIP(ipStr)
		if finalIP == nil {
			udpNATBufPool.Put(bufPtr)
			continue
		}
		dg := &udpDatagram{
			sentAt: time.Now(),
			dst:    &net.UDPAddr{IP: finalIP, Port: int(dst.Port), Zone: dst.Zone},
			buf:    append([]byte(nil), data...),
		}
		udpNATBufPool.Put(bufPtr)
		e.touch()

		select {
		case outQ <- dg:
		default:
			// Drop-tail при переполнении очереди: новые датаграммы отбрасываются
			// (перегрузка лучше бесконечного HoL-блокинга).
		}
	}
	close(outQ)
	<-queueDone
}

// parseUDPAddrHeader разбирает [1B atyp][addr][2B port] заголовок датаграммы.
func parseUDPAddrHeader(buf []byte) (*net.UDPAddr, []byte, error) {
	if len(buf) < 1 {
		return nil, nil, errors.New("udp header short")
	}
	atyp := buf[0]
	off := 1
	var ip net.IP
	switch atyp {
	case 0x01:
		if len(buf) < off+4+2 {
			return nil, nil, errors.New("udp v4 header short")
		}
		ip = net.IP(append([]byte(nil), buf[off:off+4]...)).To16()
		off += 4
	case 0x04:
		if len(buf) < off+16+2 {
			return nil, nil, errors.New("udp v6 header short")
		}
		ip = net.IP(append([]byte(nil), buf[off:off+16]...))
		off += 16
	default:
		return nil, nil, errors.New("udp atyp unsupported")
	}
	port := binary.BigEndian.Uint16(buf[off : off+2])
	off += 2
	return &net.UDPAddr{IP: ip, Port: int(port)}, buf[off:], nil
}

// encodeUDPAddrHeader кодирует адрес пира в [1B atyp][addr][2B port].
func encodeUDPAddrHeader(addr *net.UDPAddr) []byte {
	if ip4 := addr.IP.To4(); ip4 != nil {
		out := make([]byte, 1+4+2)
		out[0] = 0x01
		copy(out[1:5], ip4)
		binary.BigEndian.PutUint16(out[5:7], uint16(addr.Port))
		return out
	}
	out := make([]byte, 1+16+2)
	out[0] = 0x04
	copy(out[1:17], addr.IP.To16())
	binary.BigEndian.PutUint16(out[17:19], uint16(addr.Port))
	return out
}
