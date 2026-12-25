package panel

// Multi-Node Cluster Sync (VSM v5): master -> edge.
//
// Роли: standalone (по умолчанию, кластера нет), master (панель управления
// пушит дельты пользователей на edge-узлы), edge (принимает дельты).
//
// Дельта — подписанный HMAC-SHA256 снимок изменений пользователей:
//   body  = {"ts": unix, "nonce": hex, "users": [...]}
//   sig   = hex(HMAC-SHA256(clusterSecret, body))
//   POST /api/cluster/sync  заголовки: X-VSM-Cluster-Sig, X-VSM-Cluster-TS
//
// Edge проверяет: подпись (constant-time), timestamp ±30 c, nonce не повторялся
// (anti-replay, окно 10 минут) — затем применяет дельту через O(1) hot-мутации
// (UpsertUserHot/DeleteUserHot) БЕЗ разрыва активных сессий неизменённых
// пользователей. WAL edge-узла получает те же операции — состояние переживает
// рестарт.
//
// Master пушит с retry (2 попытки) и таймаутом 3 c на узел; узел, не принявший
// дельту, помечается сбойным (алерт через alerts.go).

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"vsm-core/pkg/proto"
)

const (
	// clusterClockSkew — допустимое расхождение часов master/edge.
	clusterClockSkew = 30 * time.Second
	// clusterNonceWindow — окно anti-replay (совпадает с skew-окном дельт).
	clusterNonceWindow = 10 * time.Minute
	// clusterPushTimeout — таймаут пуша дельты на один edge-узел.
	clusterPushTimeout = 3 * time.Second
	// clusterPushRetries — число попыток пуша на узел.
	clusterPushRetries = 2
)

// ClusterRole — роль узла в кластере.
type ClusterRole string

const (
	ClusterStandalone ClusterRole = "standalone"
	ClusterMaster     ClusterRole = "master"
	ClusterEdge       ClusterRole = "edge"
)

// ClusterDelta — тело дельты (подписывается целиком).
type ClusterDelta struct {
	TS      int64              `json:"ts"`
	Nonce   string             `json:"nonce"`
	Users   []proto.UserConfig `json:"users,omitempty"`
	Deleted []string           `json:"deleted,omitempty"`
}

// SignClusterDelta — подпись дельты: hex(HMAC-SHA256(secret, body)).
// Чистая функция — тестируется на векторах.
func SignClusterDelta(secret string, d *ClusterDelta) (string, []byte, error) {
	body, err := json.Marshal(d)
	if err != nil {
		return "", nil, fmt.Errorf("cluster delta marshal: %w", err)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil)), body, nil
}

// verifyClusterDelta — проверка подписи (constant-time).
func verifyClusterDelta(secret string, body []byte, sigHex string) bool {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	want := mac.Sum(nil)
	got, err := hex.DecodeString(strings.TrimSpace(sigHex))
	if err != nil || len(got) != len(want) {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// nonceCache — anti-replay: множество недавних nonce с вытеснением по окну.
type clusterNonceCache struct {
	mu    sync.Mutex
	seen  map[string]int64 // nonce -> unix
	prune int64
}

func newClusterNonceCache() *clusterNonceCache {
	return &clusterNonceCache{seen: make(map[string]int64)}
}

// Check — true, если nonce свежий (регистрирует его); false — повтор.
func (c *clusterNonceCache) Check(nonce string, now time.Time) bool {
	if nonce == "" {
		return false
	}
	nowUnix := now.Unix()
	c.mu.Lock()
	defer c.mu.Unlock()
	if nowUnix-c.prune >= 60 {
		for n, ts := range c.seen {
			if nowUnix-ts > int64(clusterNonceWindow.Seconds()) {
				delete(c.seen, n)
			}
		}
		c.prune = nowUnix
	}
	if last, ok := c.seen[nonce]; ok && nowUnix-last <= int64(clusterNonceWindow.Seconds()) {
		return false
	}
	c.seen[nonce] = nowUnix
	return true
}

// ClusterSync — кластерный слой панели: подпись/проверка дельт, пуш на peers.
type ClusterSync struct {
	role   ClusterRole
	secret string
	peers  []string // для master: URL баз edge-узлов (https://edge1.example.com)

	nonces *clusterNonceCache // для edge: anti-replay

	client *http.Client
}

// NewClusterSync — clusterRole: standalone|master|edge, clusterSecret, clusterPeers.
func NewClusterSync(role ClusterRole, secret string, peers []string) *ClusterSync {
	r := ClusterRole(strings.ToLower(strings.TrimSpace(string(role))))
	if r != ClusterMaster && r != ClusterEdge {
		r = ClusterStandalone
	}
	cs := &ClusterSync{
		role:   r,
		secret: strings.TrimSpace(secret),
		peers:  peers,
		nonces: newClusterNonceCache(),
		client: &http.Client{Timeout: clusterPushTimeout},
	}
	if r != ClusterStandalone && cs.secret == "" {
		// Кластер без секрета — дельты не подписываются/не принимаются.
		cs.role = ClusterStandalone
	}
	return cs
}

// Role — текущая роль (телеметрия панели).
func (c *ClusterSync) Role() ClusterRole { return c.role }

// PushDelta — master пушит дельту на все edge-узлы (retry, таймаут 3 c).
// Возвращает число узлов, принявших дельту, и список сбойных URL.
func (c *ClusterSync) PushDelta(d *ClusterDelta) (accepted int, failed []string) {
	if c == nil || c.role != ClusterMaster || len(c.peers) == 0 {
		return 0, nil
	}
	if d.Nonce == "" {
		raw := make([]byte, 16)
		if _, err := rand.Read(raw); err != nil {
			return 0, nil
		}
		d.Nonce = hex.EncodeToString(raw)
	}
	if d.TS == 0 {
		d.TS = time.Now().Unix()
	}
	sig, body, err := SignClusterDelta(c.secret, d)
	if err != nil {
		return 0, nil
	}
	for _, peer := range c.peers {
		url := strings.TrimRight(peer, "/") + "/api/cluster/sync"
		ok := false
		for attempt := 0; attempt < clusterPushRetries && !ok; attempt++ {
			req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
			if err != nil {
				break
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-VSM-Cluster-Sig", sig)
			req.Header.Set("X-VSM-Cluster-TS", fmt.Sprintf("%d", d.TS))
			resp, err := c.client.Do(req)
			if err != nil {
				continue // retry
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ok = true
			} else if resp.StatusCode >= 400 && resp.StatusCode < 500 {
				break // 4xx — retry бессмыслен (подпись/nonce/формат)
			}
		}
		if ok {
			accepted++
		} else {
			failed = append(failed, peer)
		}
	}
	return accepted, failed
}

// HandleSync — POST /api/cluster/sync на edge: проверка подписи + timestamp
// ±30 c + nonce, затем применение дельты. apply — колбэк панели (commit/remove
// через WAL + реестр, без разрыва активных сессий).
func (c *ClusterSync) HandleSync(p *Panel, w http.ResponseWriter, r *http.Request) {
	if c == nil || c.role != ClusterEdge {
		writeErr(w, http.StatusNotFound, "not an edge node")
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "body too large")
		return
	}
	if !verifyClusterDelta(c.secret, body, r.Header.Get("X-VSM-Cluster-Sig")) {
		writeErr(w, http.StatusUnauthorized, "bad signature")
		return
	}
	var d ClusterDelta
	if err := json.Unmarshal(body, &d); err != nil {
		writeErr(w, http.StatusBadRequest, "bad delta json")
		return
	}
	now := time.Now()
	skew := now.Unix() - d.TS
	if skew < 0 {
		skew = -skew
	}
	if skew > int64(clusterClockSkew.Seconds()) {
		writeErr(w, http.StatusUnauthorized, "delta timestamp out of window")
		return
	}
	if !c.nonces.Check(d.Nonce, now) {
		writeErr(w, http.StatusConflict, "replayed delta nonce")
		return
	}
	applied, err := p.applyClusterDelta(&d)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = p.audit.Record("cluster", "cluster_sync", "", reqIP(r),
		fmt.Sprintf("applied=%d deleted=%d from=%s", applied, len(d.Deleted), reqIP(r)))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "applied": applied})
}

// applyClusterDelta — применение дельты на edge: O(1) hot-мутации каждого
// пользователя + WAL. Активные сессии неизменённых пользователей не трогаются
// (UpsertUserHot кикает только выключенных/просроченных).
func (p *Panel) applyClusterDelta(d *ClusterDelta) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	applied := 0
	for _, u := range d.Users {
		if u.Name == "" {
			continue
		}
		if err := p.commitUser(u); err != nil {
			return applied, fmt.Errorf("cluster delta user %s: %w", u.Name, err)
		}
		applied++
	}
	for _, name := range d.Deleted {
		if name == "" {
			continue
		}
		if err := p.removeUser(name); err != nil {
			return applied, fmt.Errorf("cluster delta delete %s: %w", name, err)
		}
		applied++
	}
	return applied, nil
}

// SyncFullSnapshot — master: полная синхронизация реестра на edge (первичный
// bootstrap или восстановление после сбоя узла).
func (c *ClusterSync) SyncFullSnapshot(users []proto.UserConfig) (int, []string) {
	return c.PushDelta(&ClusterDelta{Users: users})
}
