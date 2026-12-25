package panel

// Audit Log (VSM v5): кольцевой буфер в памяти + audit.log на диске с ротацией.
//
// Что логируется: логин/ошибки логина, CRUD пользователей, kick, изменения
// конфига/TLS, cluster-sync дельты, сброс устройств. Каждая запись — одна
// JSONL-строка. Ротация: при превышении auditMaxBytes файл переименовывается
// в audit.log.1 (предыдущий .1 затирается), буфер в памяти — фиксированный
// кольцевой (последние N записей для GET /api/audit).

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// auditRingSize — размер кольцевого буфера в памяти (GET /api/audit).
	auditRingSize = 1000
	// auditMaxBytes — порог ротации audit.log.
	auditMaxBytes = 8 << 20 // 8 МБ
	// auditMaxLineBytes — защита от гигантских записей.
	auditMaxLineBytes = 64 << 10
)

// AuditEntry — одна запись аудита.
type AuditEntry struct {
	TS     int64  `json:"ts"`
	Actor  string `json:"actor"`            // кто: admin username / "cluster" / "tgbot"
	Action string `json:"action"`           // login | login_fail | user_add | user_update | user_delete | kick | config | tls | devices_reset | cluster_sync | backup
	Target string `json:"target,omitempty"` // пользователь/объект
	IP     string `json:"ip,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// AuditLog — потокобезопасный аудит: кольцо в памяти + JSONL-файл с ротацией.
type AuditLog struct {
	mu      sync.Mutex
	ring    []AuditEntry
	file    *os.File
	path    string
	size    int64
	nowFn   func() time.Time
	enabled bool
}

// NewAuditLog открывает (создаёт при отсутствии) audit.log рядом с configPath.
// configPath пуст — только кольцевой буфер в памяти (тесты).
func NewAuditLog(configPath string) (*AuditLog, error) {
	a := &AuditLog{
		ring:  make([]AuditEntry, 0, auditRingSize),
		nowFn: time.Now,
	}
	if configPath == "" {
		return a, nil
	}
	a.path = filepath.Join(filepath.Dir(configPath), "audit.log")
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, fmt.Errorf("audit log: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("audit log stat: %w", err)
	}
	a.file = f
	a.size = st.Size()
	a.enabled = true
	return a, nil
}

// Record — добавляет запись в кольцо и (если включён) в файл.
// Ошибка записи файла возвращается наверх (не проглатывается), но кольцо
// пополняется всегда — аудит не теряет события при проблемах с диском.
func (a *AuditLog) Record(actor, action, target, ip, detail string) error {
	e := AuditEntry{
		TS:     a.nowFn().Unix(),
		Actor:  actor,
		Action: action,
		Target: target,
		IP:     ip,
		Detail: detail,
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.ring) >= auditRingSize {
		copy(a.ring, a.ring[1:])
		a.ring[len(a.ring)-1] = e
	} else {
		a.ring = append(a.ring, e)
	}
	if a.file == nil {
		return nil
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("audit marshal: %w", err)
	}
	if len(raw) > auditMaxLineBytes {
		// Обрезаем detail, а не теряем запись.
		e.Detail = truncateAuditDetail(e.Detail, auditMaxLineBytes/2)
		raw, err = json.Marshal(e)
		if err != nil {
			return fmt.Errorf("audit marshal: %w", err)
		}
	}
	if _, err := a.file.Write(append(raw, '\n')); err != nil {
		return fmt.Errorf("audit write: %w", err)
	}
	a.size += int64(len(raw)) + 1
	return a.maybeRotateLocked()
}

// maybeRotateLocked — ротация: audit.log -> audit.log.1 (предыдущий .1 затирается).
func (a *AuditLog) maybeRotateLocked() error {
	if a.size < auditMaxBytes {
		return nil
	}
	if err := a.file.Close(); err != nil {
		return fmt.Errorf("audit rotate close: %w", err)
	}
	a.file = nil
	if err := os.Rename(a.path, a.path+".1"); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("audit rotate rename: %w", err)
	}
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return fmt.Errorf("audit rotate reopen: %w", err)
	}
	a.file = f
	a.size = 0
	return nil
}

// truncateAuditDetail — обрезка detail по границе, без разрыва UTF-8 рун.
func truncateAuditDetail(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := s[:max]
	// Откатываемся от оборванной многобайтовой руны.
	for len(cut) > 0 && (cut[len(cut)-1]&0xC0) == 0x80 {
		cut = cut[:len(cut)-1]
	}
	return cut
}

// Entries — копия кольцевого буфера (новые первыми) для GET /api/audit.
func (a *AuditLog) Entries(limit int, actionFilter string) []AuditEntry {
	if limit <= 0 || limit > auditRingSize {
		limit = auditRingSize
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]AuditEntry, 0, limit)
	for i := len(a.ring) - 1; i >= 0 && len(out) < limit; i-- {
		e := a.ring[i]
		if actionFilter != "" && !strings.EqualFold(e.Action, actionFilter) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// Close закрывает файл аудита.
func (a *AuditLog) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.file == nil {
		return nil
	}
	err := a.file.Close()
	a.file = nil
	return err
}
