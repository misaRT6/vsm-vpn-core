package proto

// Adaptive ML-DPI Traffic Shaper — ломает статистические классификаторы
// "TLS-in-TLS"/VPN-трафика на клиентской стороне, не роняя интерактивный RTT:
//
//   - Uplink Coalescing: серии мелких кадров yamux объединяются в адаптивном
//     окне 4–12 мс перед отдачей в AEAD-конн. ОДИНОКИЙ кадр после простоя уходит
//     мгновенно (минимальный пинг интерактива), сливать начинаем только когда
//     кадры приходят пачкой. Порядок байт строго сохраняется.
//   - Downlink Burst-Shaping: bulk-поток доставки сглаживается в профиль
//     медиа/P2P-чанков (бёрсты 128–512 КБ + случайная пауза между бёрстами);
//     при интерактивной активности (мелкие кадры) буферизация/паузы полностью
//     отключаются на 1.5 с — DNS/RPC/игровые кадры идут без задержек.
//   - Нелинейный паддинг: длины pad-а тянутся из степенного (не равномерного)
//     распределения и гарантированно НЕ кратны 16 байтам (см. shaperPadLen).
//
// Шейпер — чистая обёртка net.Conn поверх AEAD-конна под yamux: он не знает
// ни про TLS, ни про yamux, работает одинаково для WS, stream-one и packet-up.

import (
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ShaperProfile — профиль адаптивного шейпера.
type ShaperProfile string

const (
	ShaperOff      ShaperProfile = "off"
	ShaperBalanced ShaperProfile = "balanced"
	ShaperStealth  ShaperProfile = "stealth"
)

// ParseShaperProfile разбирает профиль из конфига (пустое/неизвестное — balanced).
func ParseShaperProfile(s string) ShaperProfile {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "off":
		return ShaperOff
	case "stealth":
		return ShaperStealth
	default:
		return ShaperBalanced
	}
}

const (
	// DefaultMtuHint — MTU-подобный целевой размер чанка аплинка (VSM v5):
	// под 4G/5G без IP-фрагментации. Диапазон клампинга [1200, 1500].
	DefaultMtuHint = 1380
	MtuHintMin     = 1200
	MtuHintMax     = 1500
	// shaperMtuOverhead — служебный запас на AEAD-таг (16) и обрамление кадра.
	shaperMtuOverhead = 33

	shaperInteractiveFrame = 512                     // кадр меньше — признак интерактива
	shaperInteractiveHold  = 1500 * time.Millisecond // авто-отключение буферизации
	shaperBurstMin         = 128 << 10               // бёрст downlink 128 КБ
	shaperBurstMax         = 512 << 10               // бёрст downlink 512 КБ
)

// ClampMTU приводит mtuHint к допустимому диапазону [1200, 1500];
// 0/не задано — DefaultMtuHint (1380).
func ClampMTU(mtu int) int {
	if mtu <= 0 {
		return DefaultMtuHint
	}
	if mtu < MtuHintMin {
		return MtuHintMin
	}
	if mtu > MtuHintMax {
		return MtuHintMax
	}
	return mtu
}

// coalesceWindow — адаптивное окно слияния аплинка (случайное на каждый цикл):
// 4–8 мс balanced, 8–12 мс stealth.
func (s *shapedConn) coalesceWindow() time.Duration {
	if s.profile == ShaperStealth {
		return time.Duration(8+rand.IntN(5)) * time.Millisecond
	}
	return time.Duration(4+rand.IntN(5)) * time.Millisecond
}

// burstGap — случайная пауза между downlink-бёрстами (не периодическая:
// равномерный джиттер ломает лаг-автокорреляцию IAT).
func (s *shapedConn) burstGap() time.Duration {
	if s.profile == ShaperStealth {
		return time.Duration(500+rand.IntN(2500)) * time.Microsecond
	}
	return time.Duration(200+rand.IntN(1000)) * time.Microsecond
}

// shaperPadLen — нелинейный случайный паддинг в [minPad, maxPad]:
// степенное распределение (мелкие паддинги чаще крупных, без равномерных
// пиков гистограммы) с жёсткой гарантией НЕ кратности 16 байтам.
// Используется и без включённого шейпера (см. computePadLenShared).
func shaperPadLen(rng *rand.ChaCha8, minPad, maxPad int) int {
	if maxPad < minPad {
		maxPad = minPad
	}
	span := maxPad - minPad + 1
	if span > 1 {
		// Нелинейность через квадратичный вес: u^2 смещает выбор к малым паддингам —
		// гистограмма длин перестаёт быть равномерной (анти-фолдинг ML-классификаторов).
		var b [8]byte
		_, _ = rng.Read(b[:])
		u := float64(binary.BigEndian.Uint64(b[:])>>11) / float64(1<<53) // [0,1)
		minPad += int(u * u * float64(span-1))
	}
	// Гарантия «НЕ кратный 16»: сдвигаем кратные значения на 1..14.
	if minPad%16 == 0 {
		var j [1]byte
		_, _ = rng.Read(j[:])
		minPad += 1 + int(j[0])%14
	}
	return minPad
}

// shapedConn — обёртка net.Conn: coalescing аплинка + burst-shaping даунлинка.
type shapedConn struct {
	net.Conn
	profile ShaperProfile
	// flushBytes — порог слияния аплинка, выведенный из mtuHint:
	// целевой размер TLS-записи без IP-фрагментации (mtu − overhead).
	flushBytes int

	writeMu       sync.Mutex // сериализует фактические s.Conn.Write (исключает перестановку байт)
	mu            sync.Mutex
	pending       []byte
	pendingAt     time.Time // нулевое значение = пустой буфер
	lastFlush     time.Time
	pendingErr    error // ошибка отложенной записи всплывает на следующем Write/Close
	flushWake     chan struct{}
	closed        atomic.Bool
	closeOnce     sync.Once
	closeErr      error
	writeDeadline time.Time
	closeDone     chan struct{}
	flusherOnce   sync.Once

	downMu           sync.Mutex
	interactiveUntil time.Time
	burstBudget      int
}

// NewShapedConn оборачивает конн шейпером (для ShaperOff возвращает конн как есть).
// MTU-хинт — DefaultMtuHint (1380).
func NewShapedConn(conn net.Conn, profile ShaperProfile) net.Conn {
	return NewShapedConnWithMTU(conn, profile, 0)
}

// NewShapedConnWithMTU — то же с адаптивным MTU-хинтом (VSM v5):
// порог слияния аплинка = ClampMTU(mtuHint) − shaperMtuOverhead,
// чтобы кадры AEAD+TLS ложились в MTU сотовой сети без IP-фрагментации.
func NewShapedConnWithMTU(conn net.Conn, profile ShaperProfile, mtuHint int) net.Conn {
	if profile == ShaperOff {
		return conn
	}
	s := &shapedConn{
		Conn:       conn,
		profile:    profile,
		flushBytes: ClampMTU(mtuHint) - shaperMtuOverhead,
		flushWake:  make(chan struct{}),
		closeDone:  make(chan struct{}),
	}
	s.runFlusher()
	return s
}

// runFlusher — фоновый сброс накопленного аплинка по истечении окна слияния.
// Пауза между циклами СЛУЧАЙНАЯ (1–4 мс): фиксированный тикер внёс бы
// периодичность в IAT кадров на проводе (см. TestMLDPIStatisticalAudit).
func (s *shapedConn) runFlusher() {
	s.flusherOnce.Do(func() {
		go func() {
			for {
				delay := time.Duration(1000+rand.IntN(3000)) * time.Microsecond
				select {
				case <-s.closeDone:
					return
				case <-time.After(delay):
				}
				s.writeMu.Lock()
				s.mu.Lock()
				if len(s.pending) == 0 || time.Since(s.pendingAt) < s.coalesceWindow() {
					s.mu.Unlock()
					s.writeMu.Unlock()
					continue
				}
				buf := s.pending
				s.pending = nil
				s.pendingAt = time.Time{}
				s.lastFlush = time.Now()
				s.mu.Unlock()
				if _, err := s.Conn.Write(buf); err != nil {
					s.mu.Lock()
					s.pendingErr = err
					s.mu.Unlock()
				}
				s.writeMu.Unlock()
			}
		}()
	})
}

func (s *shapedConn) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.Conn.SetWriteDeadline(t); err != nil {
		return err
	}
	s.writeDeadline = t
	return nil
}

func (s *shapedConn) SetDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.Conn.SetDeadline(t); err != nil {
		return err
	}
	s.writeDeadline = t
	return nil
}

// Write шейпирует аплинк: одинокий кадр после простоя — мгновенно; серия мелких
// кадров — слияние в окне до shaperCoalesceFlushBytes. Порядок байт строго сохранён
// благодаря сериализации writeMu (порядок блокировок всегда: writeMu -> mu).
func (s *shapedConn) Write(p []byte) (int, error) {
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed.Load() {
		return 0, net.ErrClosed
	}

	s.mu.Lock()
	if s.pendingErr != nil {
		err := s.pendingErr
		s.pendingErr = nil
		s.mu.Unlock()
		return 0, err
	}
	if !s.writeDeadline.IsZero() && !time.Now().Before(s.writeDeadline) {
		s.mu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
	if len(s.pending) > 0 {
		// Есть неотправленный хвост — только дополнение в конец (порядок!).
		s.pending = append(s.pending, p...)
		total := len(s.pending)
		flush := total >= s.flushBytes || time.Since(s.pendingAt) >= s.coalesceWindow()
		buf := s.pending
		if flush {
			s.pending = nil
			s.pendingAt = time.Time{}
			s.lastFlush = time.Now()
		}
		s.mu.Unlock()
		if !flush {
			return len(p), nil
		}
		prefix := len(buf) - len(p)
		n, err := s.Conn.Write(buf)
		if n < prefix {
			// Only the prefix was already accepted by an earlier Write.
			s.mu.Lock()
			s.pending = append([]byte(nil), buf[n:prefix]...)
			s.pendingAt = time.Now()
			s.mu.Unlock()
		}
		return max(0, n-prefix), err
	}
	if s.profile != ShaperOff && len(p) < s.flushBytes {
		now := time.Now()
		if now.Sub(s.lastFlush) > s.coalesceWindow() {
			// Одинокий интерактивный кадр после простоя — мгновенно (минимальный пинг).
			s.lastFlush = now
			s.mu.Unlock()
			return s.Conn.Write(p)
		}
		// Пачка мелких кадров: копим в окне слияния.
		s.pending = append(s.pending, p...)
		s.pendingAt = now
		s.mu.Unlock()
		return len(p), nil
	}
	s.lastFlush = time.Now()
	s.mu.Unlock()
	return s.Conn.Write(p)
}

// Read шейпирует даунлинк: bulk-поток — бёрстами 128–512 КБ со случайной
// паузой между ними; интерактив (мелкие кадры) — passthrough на 1.5 с.
func (s *shapedConn) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	if s.profile == ShaperOff || n <= 0 {
		return n, err
	}
	now := time.Now()
	if n < shaperInteractiveFrame {
		s.downMu.Lock()
		s.interactiveUntil = now.Add(shaperInteractiveHold)
		s.downMu.Unlock()
		return n, err
	}
	s.downMu.Lock()
	if now.Before(s.interactiveUntil) {
		s.downMu.Unlock()
		return n, err
	}
	s.burstBudget -= n
	if s.burstBudget > 0 {
		s.downMu.Unlock()
		return n, err
	}
	s.burstBudget = shaperBurstMin + rand.IntN(shaperBurstMax-shaperBurstMin+1)
	s.downMu.Unlock()
	// Граница бёрста: короткая случайная пауза — сглаживание в профиль медиа-чанков.
	time.Sleep(s.burstGap())
	return n, err
}

// flushOnClose runs only after new writes have been disabled. The stream-one
// client uses an io.PipeWriter, which has no write deadline. Closing its write
// end interrupts the final write even when the HTTP reader has stopped.
func (s *shapedConn) flushOnClose(buf []byte, until time.Time) error {
	if stream, ok := s.Conn.(*AEADStreamConn); ok {
		if pw, ok := stream.w.(*io.PipeWriter); ok {
			done := make(chan struct{})
			timer := time.AfterFunc(time.Until(until), func() {
				_ = pw.CloseWithError(os.ErrDeadlineExceeded)
				close(done)
			})
			_, err := stream.Write(buf)
			if !timer.Stop() {
				<-done
				if errors.Is(err, io.ErrClosedPipe) {
					return os.ErrDeadlineExceeded
				}
			}
			return err
		}
	}
	_ = s.Conn.SetWriteDeadline(until)
	_, err := s.Conn.Write(buf)
	return err
}

func (s *shapedConn) Close() error {
	s.closeOnce.Do(func() {
		var err error
		flushUntil := time.Now().Add(200 * time.Millisecond)
		if b, ok := s.Conn.(interface{ BeginCloseBudget() time.Time }); ok {
			if end := b.BeginCloseBudget(); end.Before(flushUntil) {
				flushUntil = end
			}
		}
		s.closed.Store(true)
		close(s.closeDone)
		// Пытаемся сделать быстрый graceful flush только если нижележащий Write
		// сейчас не заблокирован; иначе не ждём writeMu, а сразу прерываем I/O
		// через SetWriteDeadline + Close(), чтобы Close() никогда не зависал.
		if s.writeMu.TryLock() {
			s.mu.Lock()
			buf := s.pending
			s.pending = nil
			s.pendingAt = time.Time{}
			perr := s.pendingErr
			s.pendingErr = nil
			s.mu.Unlock()
			if len(buf) > 0 {
				if werr := s.flushOnClose(buf, flushUntil); werr != nil {
					err = werr
				}
			}
			s.writeMu.Unlock()
			if perr != nil && err == nil {
				err = perr
			}
		} else {
			_ = s.Conn.SetWriteDeadline(time.Now())
		}
		s.closeErr = s.Conn.Close()
		if err != nil {
			if s.closeErr == nil {
				s.closeErr = err
			} else {
				s.closeErr = errors.Join(err, s.closeErr)
			}
		}
	})
	return s.closeErr
}

// SetShaperProfile задаёт профиль паддинга AEAD-конна (вызывается до старта трафика).
func (c *AEADWSConn) SetShaperProfile(p ShaperProfile) {
	c.shaperProf.Store(int32(shaperProfileEnum(p)))
}

func (c *AEADStreamConn) SetShaperProfile(p ShaperProfile) {
	c.shaperProf.Store(int32(shaperProfileEnum(p)))
}

func shaperProfileEnum(p ShaperProfile) int32 {
	switch p {
	case ShaperOff:
		return 0
	case ShaperStealth:
		return 2
	default:
		return 1
	}
}

// computePadLenShared — общая политика паддинга WS/stream-one/packet-up коннов:
// нелинейный паддинг (не кратный 16) с компактным профилем для мелких C->S кадров
// (yamux WindowUpdate/ACK/HTTP GET), чтобы не раздувать c2s_len_mean выше
// естественного браузерного HTTP/2 профиля (40–90 Б) и не сжигать трафик CDN.
func computePadLenShared(rng *rand.ChaCha8, prof int32, dataLen int, seq uint64) int {
	var minPad, maxPad int
	switch {
	case dataLen < 128 && seq >= 6:
		minPad, maxPad = 1, 29
	case seq < 6 || dataLen < 512:
		minPad, maxPad = 7, 63
	case dataLen >= 16200:
		minPad, maxPad = 0, 31
	default:
		minPad, maxPad = 7, 79
	}
	if ShaperProfile(prof) == ShaperStealth {
		switch {
		case dataLen < 128 && seq >= 6:
			minPad, maxPad = 3, 47
		case seq < 6 || dataLen < 512:
			minPad, maxPad = 11, 95
		case dataLen >= 16200:
			minPad, maxPad = 0, 47
		default:
			minPad, maxPad = 13, 127
		}
	}
	if prof == 0 { // off: равномерное распределение v2 (с гарантией не-кратности 16)
		pad := minPad + int(rng.Uint64()%uint64(maxPad-minPad+1))
		if pad%16 == 0 {
			pad++
		}
		return pad
	}
	return shaperPadLen(rng, minPad, maxPad)
}

var _ = atomic.Int32{} // атомарный профиль хранится в полях shaperProf коннов
