package camouflage

// Background Decoy Chaff (VSM v5).
//
// Опция backgroundChaff (default false): когда пользователь неактивен
// дольше порога (случайные 45–120 с с джиттером, анти-периодичность),
// движок делает 1–2 лёгких GET мелких ассетов/API сайта-приманки В ТОМ ЖЕ
// HTTP/2-соединении (общий httpClient — общий H2-пул). Idle-туннель с
// живым декой-трафиком перестаёт выглядеть «мёртвым» соединением, которое
// DPI/антифрод умеют помечать.
//
// Ключевое свойство: chaff никогда не срабатывает при активном трафике —
// часы простоя тикают только от ActivityClock, который клиент двигает на
// каждом OpenTargetStream.

import (
	"context"
	"log"
	"sync/atomic"
	"time"
)

// Диапазон простоя перед chaff-циклом (сек) — с джиттером, без периодичности.
const (
	chaffIdleMinSec = 45
	chaffIdleMaxSec = 120
)

// ActivityClock — часы простоя туннеля: клиент двигает их при активности.
type ActivityClock struct {
	lastActivity atomic.Int64 // unix sec
}

// Ping отмечает активность пользователя (каждый открытый поток туннеля).
func (c *ActivityClock) Ping() {
	if c != nil {
		c.lastActivity.Store(time.Now().Unix())
	}
}

// IdleFor — сколько секунд туннель простаивает (Ping не вызывался — считаем от старта).
func (c *ActivityClock) IdleFor() time.Duration {
	if c == nil {
		return 0
	}
	last := c.lastActivity.Load()
	if last == 0 {
		return 0
	}
	return time.Since(time.Unix(last, 0))
}

// chaffIdleThreshold — порог простоя для одного цикла: случайные 45–120 c.
// Чистая функция с инъекцией случайности — тестируется на диапазон/джиттер.
func chaffIdleThreshold() time.Duration {
	return time.Duration(randRange(chaffIdleMinSec, chaffIdleMaxSec)) * time.Second
}

// chaffRequestsPerCycle — 1–2 лёгких GET за цикл.
func chaffRequestsPerCycle() int {
	return randRange(1, 2)
}

// pickChaffPaths выбирает до limit «мелких» путей для chaff-GET: ассеты и
// превью из контекста визита. Никогда не возвращает пустой список, если
// есть хоть какой-то ассет.
func pickChaffPaths(sess *SessionContext, limit int) []string {
	if sess == nil || limit <= 0 {
		return nil
	}
	var paths []string
	if sess.ThumbURL != "" {
		paths = append(paths, sess.ThumbURL)
	}
	for _, seg := range sess.SegmentURLs {
		if len(paths) >= limit {
			break
		}
		paths = append(paths, seg)
	}
	return paths
}

// RunChaff — фоновый цикл chaff (запускается горутиной из клиента).
func RunChaff(ctx context.Context, e *BrowserEngine, clock *ActivityClock, getSess func() *SessionContext) {
	runChaffLoop(ctx, e, clock, getSess, 5*time.Second, chaffIdleThreshold)
}

// runChaffLoop — общий цикл с инъекцией интервала проверки и порога простоя
// (прод: 5 c и chaffIdleThreshold; тесты — миллисекунды и детерминированный порог).
func runChaffLoop(ctx context.Context, e *BrowserEngine, clock *ActivityClock, getSess func() *SessionContext, checkInterval time.Duration, thresholdFn func() time.Duration) {
	if e == nil || !e.cfg.BackgroundChaff {
		return
	}
	threshold := thresholdFn()
	check := time.NewTicker(checkInterval)
	defer check.Stop()

	// lastChaff — момент последнего chaff-цикла. Без него длительный простой
	// (IdleFor() >> порога) удовлетворял бы условию на КАЖДОМ тике — chaff
	// стрелял бы каждые checkInterval (5 c) вместо задуманных 45–120 c,
	// создавая периодичный всплеск, который мы как раз маскируем.
	lastChaff := time.Time{}

	for {
		select {
		case <-ctx.Done():
			return
		case <-check.C:
		}
		if clock == nil || clock.IdleFor() < threshold {
			continue
		}
		if !lastChaff.IsZero() && time.Since(lastChaff) < threshold {
			continue
		}
		// Новый порог на каждый цикл: интервал между chaff-вспышками
		// нерегулярен (джиттер 45–120 c ломает периодический паттерн).
		threshold = thresholdFn()
		lastChaff = time.Now()

		paths := pickChaffPaths(getSess(), chaffRequestsPerCycle())
		for _, p := range paths {
			if ctx.Err() != nil {
				return
			}
			cCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if _, _, err := e.doBrowserGET(cCtx, p, ""); err != nil {
				// Chaff — фон: ошибка не блокирует туннель и не меняет здоровье CDN
				// (doBrowserGET через httpClient уже учитывает здоровье — осознанно).
				log.Printf("[vsm-camo] chaff GET %s: %v", p, err)
			}
			cancel()
		}
	}
}
