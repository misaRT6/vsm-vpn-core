package vsm

// Анти-слив (VSM v5): лимит уникальных подсетей на пользователя.
//
// Проблема: один PSK раскладывают на толпу — каждый клиент сидит с другого
// IP, а лимит MaxSessions считает сессии, не людей. Решение: за скользящее
// окно 10 минут учитываем уникальные ПОДСЕТИ — /24 для IPv4 (типичный CGNAT
// даёт соседей в одном /24) и /64 для IPv6. Превышение maxUniqueIPs — отказ
// в новой сессии (admitIPLimit) + метрика vsm_iplimit_rejected_total.
//
// Память: на пользователя — map подсеть -> lastSeen; prune выметает записи
// старше окна раз в 60 c. На 60k пользователей это десятки тысяч мелких map,
// O(1) на проверку.

import (
	"net"
	"strings"
	"sync"
	"time"
)

// ipLimitWindow — скользящее окно учёта уникальных подсетей.
const ipLimitWindow = 10 * time.Minute

// ipLimitTracker — скользящее окно уникальных подсетей на пользователя.
type ipLimitTracker struct {
	mu    sync.Mutex
	max   int // 0 = лимит выключен
	seen  map[string]map[string]int64
	prune int64 // lastPrune unix
}

func newIPLimitTracker(max int) *ipLimitTracker {
	return &ipLimitTracker{
		max:  max,
		seen: make(map[string]map[string]int64),
	}
}

// subnetKey — ключ подсети: /24 для IPv4, /64 для IPv6, сам IP как fallback.
// Чистая функция — тестируется на таблице.
func subnetKey(ipStr string) string {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return strings.TrimSpace(ipStr)
	}
	if v4 := ip.To4(); v4 != nil {
		mask := net.CIDRMask(24, 32)
		return v4.Mask(mask).String() + "/24"
	}
	mask := net.CIDRMask(64, 128)
	return ip.To16().Mask(mask).String() + "/64"
}

// Allow — регистрирует подсеть IP пользователя и решает, пускает ли лимит.
// true — в пределах maxUniqueIPs (или лимит выключен).
func (t *ipLimitTracker) Allow(user, ip string, now time.Time) bool {
	if t == nil || t.max <= 0 {
		return true
	}
	key := subnetKey(ip)
	if key == "" {
		return true
	}
	nowUnix := now.Unix()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.maybePruneLocked(nowUnix)

	subs, ok := t.seen[user]
	if !ok {
		subs = make(map[string]int64)
		t.seen[user] = subs
	}
	if last, seen := subs[key]; seen && nowUnix-last < int64(ipLimitWindow.Seconds()) {
		subs[key] = nowUnix // освежаем — активная подсеть живёт в окне
		return true
	}
	// Подсеть новая (или истекла): пускаем, если активных в окне меньше max.
	active := 0
	for k, last := range subs {
		if nowUnix-last < int64(ipLimitWindow.Seconds()) {
			active++
		} else {
			delete(subs, k)
		}
	}
	if active >= t.max {
		return false
	}
	subs[key] = nowUnix
	return true
}

// ResetUser — сброс истории подсетей пользователя (панель: devices reset).
func (t *ipLimitTracker) ResetUser(user string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.seen, user)
}

// maybePruneLocked — раз в 60 c выметает пользователей без активных подсетей.
func (t *ipLimitTracker) maybePruneLocked(nowUnix int64) {
	if nowUnix-t.prune < 60 {
		return
	}
	t.prune = nowUnix
	window := int64(ipLimitWindow.Seconds())
	for user, subs := range t.seen {
		active := false
		for k, last := range subs {
			if nowUnix-last < window {
				active = true
			} else {
				delete(subs, k)
			}
		}
		if !active {
			delete(t.seen, user)
		}
	}
}
