package vsm

// Draining (VSM v4): управляемое завершение без разрыва живых сессий.
//
// StartDraining закрывает сервер для НОВЫХ сессий (admitSession отказывает с
// admitDraining ещё до проверки лимитов), но не трогает уже установленные
// туннели. DrainSessions ждёт опустошения до заданного дедлайна — после него
// вызывающая сторона гарантированно сбрасывает статистику и завершает процесс.

import (
	"errors"
	"time"

	"vsm-core/pkg/proto"
)

// StartDraining переводит сервер в режим слива новых сессий.
func (s *EdgeServer) StartDraining() {
	if s.draining.CompareAndSwap(false, true) {
		s.AddLog("WARN", "SYS", "", "", "Server entering draining mode: new sessions are rejected, live sessions keep running")
	}
}

// IsDraining — находится ли сервер в режиме слива.
func (s *EdgeServer) IsDraining() bool { return s.draining.Load() }

// DrainSessions ждёт опустошения активных сессий до дедлайна.
// Возвращает число оставшихся активных сессий.
func (s *EdgeServer) DrainSessions(timeout time.Duration) int {
	deadline := time.Now().Add(timeout)
	for {
		left := s.activeSessions.Load()
		if left <= 0 || time.Now().After(deadline) {
			return int(left)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// HandshakeCounters — срез счётчиков handshake для телеметрии и Prometheus.
type HandshakeCounters struct {
	ClassicOK int64
	PQOK      int64
	Fail      int64
	Replay    int64
}

// Handshakes возвращает срез счётчиков handshake по режимам/результатам.
func (s *EdgeServer) Handshakes() HandshakeCounters {
	return HandshakeCounters{
		ClassicOK: s.handshakesClassicOK.Load(),
		PQOK:      s.handshakesPQOK.Load(),
		Fail:      s.handshakesFail.Load(),
		Replay:    s.handshakesReplay.Load(),
	}
}

// SSRFBlockedTotal — суммарное число SSRF-блокировок ACL на исходящих дозвонах.
func (s *EdgeServer) SSRFBlockedTotal() int64 { return ssrfBlockedTotal.Load() }

// recordHandshakeFailure классифицирует ошибку handshake для метрик.
func (s *EdgeServer) recordHandshakeFailure(err error) {
	s.handshakesFail.Add(1)
	if errors.Is(err, proto.ErrReplay) {
		s.handshakesReplay.Add(1)
	}
}
