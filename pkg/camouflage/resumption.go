package camouflage

// 0-RTT TLS Session Resumption (VSM v5).
//
// Реальный браузер переиспользует TLS Session Tickets: повторные соединения к
// одному origin идут с session resumption вместо полного handshake. Раньше
// каждый конн движка делал полный ECDHE-handshake — устойчивый признак
// не-браузерного клиента для DPI/антифрода.
//
// Решение: потокобезопасный LRU-кэш utls.ClientSessionState per-origin
// (ключ — serverName), объёмом 64 origin'а, общий на движок (движок живёт
// ровно одну клиентскую сессию). Кэш передаётся в utls.Config каждого
// dialUTLS — и H2, и H1, и WSS-соединения переиспользуют тикеты того же
// origin'а, как это делает браузер с общим TLS-стеком.

import (
	"container/list"
	"sync"

	utls "github.com/refraction-networking/utls"
)

// tlsSessionCacheCapacity — LRU-объём кэша сессий per-origin.
const tlsSessionCacheCapacity = 64

type tlsSessionCache struct {
	mu       sync.Mutex
	items    map[string]*list.Element
	lru      *list.List // front = самый свежий
	capacity int
}

type sessionCacheEntry struct {
	key   string
	state *utls.ClientSessionState
}

func newTLSSessionCache(capacity int) *tlsSessionCache {
	if capacity <= 0 {
		capacity = tlsSessionCacheCapacity
	}
	return &tlsSessionCache{
		items:    make(map[string]*list.Element, capacity),
		lru:      list.New(),
		capacity: capacity,
	}
}

// Get — реализация utls.ClientSessionCache.Get.
func (c *tlsSessionCache) Get(sessionKey string) (*utls.ClientSessionState, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[sessionKey]
	if !ok {
		return nil, false
	}
	c.lru.MoveToFront(el)
	return el.Value.(*sessionCacheEntry).state, true
}

// Put — реализация utls.ClientSessionCache.Put. nil-состояние удаляет запись
// (так uTLS сигнализирует о невалидном тикете — RFC 8446 §4.6.1).
func (c *tlsSessionCache) Put(sessionKey string, cs *utls.ClientSessionState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cs == nil {
		if el, ok := c.items[sessionKey]; ok {
			c.lru.Remove(el)
			delete(c.items, sessionKey)
		}
		return
	}
	if el, ok := c.items[sessionKey]; ok {
		el.Value.(*sessionCacheEntry).state = cs
		c.lru.MoveToFront(el)
		return
	}
	if c.capacity > 0 && c.lru.Len() >= c.capacity {
		// Вытесняем самый старый origin (LRU).
		oldest := c.lru.Back()
		if oldest != nil {
			entry := oldest.Value.(*sessionCacheEntry)
			c.lru.Remove(oldest)
			delete(c.items, entry.key)
		}
	}
	c.items[sessionKey] = c.lru.PushFront(&sessionCacheEntry{key: sessionKey, state: cs})
}

// Len — число закэшированных origin'ов (телеметрия/тесты).
func (c *tlsSessionCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}
