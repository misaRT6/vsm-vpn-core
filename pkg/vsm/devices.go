package vsm

// Лимит устройств по HWID (VSM v5, анти-слив слой 2).
//
// Подписка /sub/<token>?hwid=<id> (или заголовок X-Device-ID) привязывает
// устройство к пользователю: реестр user -> [hwid] с lastSeen. Пока устройств
// не больше maxDevices — hwid отдаётся вместе с профилем; сверх лимита — 403.
// Панель может сбросить привязки (POST /api/users/{name}/devices/reset).
//
// HWID — произвольная строка клиента (до 128 байт), нормализуется: trim,
// нижний регистр. Пустой hwid — устройство не учитывается (старые клиенты
// v2–v4 продолжают работать без новых флагов).

import (
	"encoding/json"
	"os"
	"strings"
	"sync"
	"time"
)

// deviceRegistry — привязки HWID пользователей (потокобезопасный реестр с
// опциональной персистентностью на диск и сохранением привязок при смене max).
type deviceRegistry struct {
	mu        sync.Mutex
	max       int // 0 = лимит выключен (читается и меняется только под mu)
	storePath string
	bound     map[string]map[string]int64
}

func newDeviceRegistry(max int) *deviceRegistry {
	return &deviceRegistry{
		max:   max,
		bound: make(map[string]map[string]int64),
	}
}

// SetMax обновляет лимит устройств БЕЗ сброса уже сохранённых привязок.
func (d *deviceRegistry) SetMax(max int) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.max = max
	d.mu.Unlock()
}

// SetStorePath подключает файл персистентности и загружает сохранённые привязки.
func (d *deviceRegistry) SetStorePath(path string) error {
	if d == nil || path == "" {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.storePath = path
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var loaded map[string]map[string]int64
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return err
	}
	if loaded != nil {
		d.bound = loaded
	}
	return nil
}

func (d *deviceRegistry) saveLocked() {
	if d.storePath == "" {
		return
	}
	data, err := json.MarshalIndent(d.bound, "", "  ")
	if err != nil {
		return
	}
	tmp := d.storePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, d.storePath)
}

// SetDeviceStorePath задаёт путь хранения HWID-реестра (переживает рестарт edge).
func (s *EdgeServer) SetDeviceStorePath(path string) error {
	s.cfgMu.Lock()
	if s.devices == nil {
		s.devices = newDeviceRegistry(s.cfg.MaxDevices)
	}
	d := s.devices
	s.cfgMu.Unlock()
	return d.SetStorePath(path)
}

// normalizeHWID — канонический hwid: trim + нижний регистр, пустой -> "".
func normalizeHWID(hwid string) string {
	return strings.ToLower(strings.TrimSpace(hwid))
}

// NormalizeHWID — экспорт для панели (аудит привязок).
func NormalizeHWID(hwid string) string { return normalizeHWID(hwid) }

// BindDevice — привязка устройства пользователя (панель /sub). false — лимит.
// Реестр читается под cfgMu.RLock: UpdateConfig (hot-reload) может параллельно
// заменить его (новый maxDevices) — прямой доступ был бы гонкой данных.
func (s *EdgeServer) BindDevice(user, hwid string) bool {
	s.cfgMu.RLock()
	d := s.devices
	s.cfgMu.RUnlock()
	return d.Bind(user, hwid, time.Now())
}

// ResetDevices — сброс привязок устройств пользователя (панель devices/reset).
func (s *EdgeServer) ResetDevices(user string) {
	s.cfgMu.RLock()
	d := s.devices
	s.cfgMu.RUnlock()
	d.ResetUser(user)
}

// BoundDevices — привязанные HWID пользователя (панель: карточка клиента).
func (s *EdgeServer) BoundDevices(user string) []string {
	s.cfgMu.RLock()
	d := s.devices
	s.cfgMu.RUnlock()
	return d.ListUser(user)
}

// Bind — привязывает устройство к пользователю. Возврат:
//   - ok=true  — устройство допущено (уже привязано или есть свободный слот);
//   - ok=false — лимит maxDevices исчерпан (403 на /sub).
func (d *deviceRegistry) Bind(user, hwid string, now time.Time) bool {
	hwid = normalizeHWID(hwid)
	if d == nil || hwid == "" || len(hwid) > 128 {
		return true
	}
	nowUnix := now.Unix()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.max <= 0 {
		return true
	}
	devs, ok := d.bound[user]
	if !ok {
		devs = make(map[string]int64)
		d.bound[user] = devs
	}
	if _, known := devs[hwid]; known {
		devs[hwid] = nowUnix
		return true
	}
	if len(devs) >= d.max {
		return false
	}
	devs[hwid] = nowUnix
	d.saveLocked()
	return true
}

// ResetUser — сброс всех привязок пользователя (панель: devices reset).
func (d *deviceRegistry) ResetUser(user string) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.bound, user)
	d.saveLocked()
}

// ListUser — привязанные устройства пользователя (панель, телеметрия).
func (d *deviceRegistry) ListUser(user string) []string {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	devs := d.bound[user]
	out := make([]string, 0, len(devs))
	for hw := range devs {
		out = append(out, hw)
	}
	return out
}
