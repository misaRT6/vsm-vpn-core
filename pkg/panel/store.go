package panel

// WAL-хранилище пользователей (VSM v4, pure-Go без CGO).
//
// Проблема: панель переписывала весь server.json (~25 МБ на 60k юзеров) на
// каждую мутацию — CRUD фризился на сотни миллисекунд.
// Решение: append-only WAL рядом с server.json. Операция add/update/delete/
// traffic — одна JSONL-строка (O(1)); полный server.json пишется только при
// компактировании (пороги по числу операций/размеру, при shutdown) атомарным
// tmp+rename, после успешной записи WAL обнуляется.
//
// Восстановление: server.json + реплей WAL; оборванная последняя строка
// (torn write после сбоя) отбрасывается — каждая строка самодостаточна,
// последний полный server.json + реплей до последней валидной операции
// консистентны.

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"vsm-core/pkg/proto"
)

const (
	// walCompactEveryOps — компактирование после N операций.
	walCompactEveryOps = 4096
	// walMaxBytes — жёсткий потолок размера WAL (компактирование досрочно).
	walMaxBytes = 16 << 20
	// walMaxOpBytes — максимум байт на одну операцию (защита от мусора в файле).
	walMaxOpBytes = 1 << 20
)

// walOp — одна операция в WAL.
type walOp struct {
	Op      string            `json:"op"`                // "add" | "update" | "delete" | "traffic"
	User    *proto.UserConfig `json:"user,omitempty"`    // add/update — полная строка
	Name    string            `json:"name,omitempty"`    // delete
	Traffic map[string]int64  `json:"traffic,omitempty"` // traffic — name -> used bytes
	TS      int64             `json:"ts,omitempty"`
}

// WALStore — append-only WAL рядом с server.json.
type WALStore struct {
	mu       sync.Mutex
	walPath  string
	walFile  *os.File
	walSize  int64
	opsCount int
	nowFn    func() time.Time
}

// OpenWALStore открывает (создаёт при отсутствии) WAL рядом с configPath и
// реплеит существующие операции поверх базового списка пользователей.
// Возвращает список пользователей после реплея.
func OpenWALStore(configPath string, base []proto.UserConfig) (*WALStore, []proto.UserConfig, error) {
	s := &WALStore{nowFn: time.Now}
	if configPath == "" {
		return s, base, nil
	}
	s.walPath = configPath + ".wal"

	users := make(map[string]proto.UserConfig, len(base))
	for _, u := range base {
		users[u.Name] = u
	}

	if f, err := os.Open(s.walPath); err == nil {
		defer f.Close()
		replayCount, rerr := replayWAL(f, users)
		if rerr != nil {
			return nil, nil, fmt.Errorf("wal replay: %w", rerr)
		}
		s.opsCount = replayCount
	}

	out := make([]proto.UserConfig, 0, len(users))
	for _, u := range users {
		out = append(out, u)
	}

	f, err := os.OpenFile(s.walPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	s.walFile = f
	s.walSize = st.Size()
	return s, out, nil
}

// replayWAL читает WAL построчно, применяя операции к users.
// Оборванный хвост (частичная запись) отбрасывается без ошибки.
func replayWAL(f *os.File, users map[string]proto.UserConfig) (int, error) {
	sc := bufio.NewReaderSize(f, 64*1024)
	ops := 0
	for {
		line, err := readWALLine(sc)
		line = []byte(strings.TrimSpace(string(line)))
		if len(line) == 0 {
			if err != nil {
				break
			}
			continue
		}
		var op walOp
		if jerr := json.Unmarshal(line, &op); jerr != nil {
			break // torn tail — реплей до последней валидной операции
		}
		applyWALOp(users, op)
		ops++
		if err != nil {
			break
		}
	}
	return ops, nil
}

// readWALLine читает одну строку с защитой от гигантских строк.
func readWALLine(sc *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := sc.ReadSlice('\n')
		buf = append(buf, chunk...)
		if err == nil {
			return buf, nil
		}
		if errors.Is(err, io.EOF) {
			return buf, err
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return buf, err
		}
		if len(buf) > walMaxOpBytes {
			return nil, fmt.Errorf("wal line exceeds %d bytes", walMaxOpBytes)
		}
	}
}

func applyWALOp(users map[string]proto.UserConfig, op walOp) {
	switch op.Op {
	case "add", "update":
		if op.User != nil && op.User.Name != "" {
			users[op.User.Name] = *op.User
		}
	case "delete":
		if op.Name != "" {
			delete(users, op.Name)
		}
	case "traffic":
		for name, used := range op.Traffic {
			u, ok := users[name]
			if !ok {
				continue
			}
			u.TrafficUsedBytes = used
			users[name] = u
		}
	}
}

// AddUser — O(1): одна JSONL-строка в WAL.
func (s *WALStore) AddUser(u proto.UserConfig) error {
	return s.appendUserOp("add", u)
}

// UpdateUser — O(1): одна JSONL-строка в WAL.
func (s *WALStore) UpdateUser(u proto.UserConfig) error {
	return s.appendUserOp("update", u)
}

// DeleteUser — O(1): одна JSONL-строка в WAL.
func (s *WALStore) DeleteUser(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.walFile == nil {
		return nil
	}
	raw, err := json.Marshal(walOp{Op: "delete", Name: name, TS: s.nowFn().Unix()})
	if err != nil {
		return err
	}
	if err := s.appendLocked(raw); err != nil {
		return err
	}
	return s.maybeCompactLocked()
}

// FlushTraffic — батч-запись накопленного трафика (name -> used bytes) одной операцией.
func (s *WALStore) FlushTraffic(snapshot map[string]int64) error {
	if len(snapshot) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.walFile == nil {
		return nil
	}
	raw, err := json.Marshal(walOp{Op: "traffic", Traffic: snapshot, TS: s.nowFn().Unix()})
	if err != nil {
		return err
	}
	if err := s.appendLocked(raw); err != nil {
		return err
	}
	return s.maybeCompactLocked()
}

func (s *WALStore) appendUserOp(op string, u proto.UserConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.walFile == nil {
		return nil
	}
	raw, err := json.Marshal(walOp{Op: op, User: &u, TS: s.nowFn().Unix()})
	if err != nil {
		return err
	}
	if err := s.appendLocked(raw); err != nil {
		return err
	}
	return s.maybeCompactLocked()
}

// appendLocked — одна запись WAL (буферизованный append, без fsync на пути
// мутации: durability обеспечивает компактирование в server.json атомарным
// rename; на shutdown выполняется Sync).
func (s *WALStore) appendLocked(raw []byte) error {
	n, err := s.walFile.Write(append(raw, '\n'))
	if err != nil {
		return err
	}
	s.walSize += int64(n)
	s.opsCount++
	return nil
}

func (s *WALStore) maybeCompactLocked() error {
	if s.opsCount < walCompactEveryOps && s.walSize < walMaxBytes {
		return nil
	}
	// Порог достигнут: сигнализируем панели компактировать в server.json —
	// writeConfigToDisk сделает атомарный rename, затем вызовет TruncateWAL.
	return walCompactNeeded
}

// walCompactNeeded — внутренний сигнал «пора компактировать» (не ошибка данных).
var walCompactNeeded = errors.New("wal compaction needed")

// IsCompactionNeeded(err) — распознаёт сигнал компактирования.
func IsCompactionNeeded(err error) bool { return errors.Is(err, walCompactNeeded) }

// Sync сбрасывает буфер WAL на диск (graceful shutdown).
func (s *WALStore) Sync() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.walFile == nil {
		return nil
	}
	return s.walFile.Sync()
}

// TruncateWAL обнуляет WAL после успешного полного сохранения server.json.
// На Windows дескриптор, открытый с os.O_APPEND, не разрешает f.Truncate(0)
// (возвращает Access is denied), поэтому закрываем файл, обнуляем и переоткрываем.
func (s *WALStore) TruncateWAL() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.walFile == nil {
		return nil
	}
	if err := s.walFile.Close(); err != nil {
		s.walFile = nil
		return err
	}
	s.walFile = nil

	tf, err := os.OpenFile(s.walPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	_ = tf.Close()

	f, err := os.OpenFile(s.walPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	s.walFile = f
	s.walSize = 0
	s.opsCount = 0
	return nil
}

// Close закрывает WAL-файл.
func (s *WALStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.walFile == nil {
		return nil
	}
	err := s.walFile.Close()
	s.walFile = nil
	return err
}

// OpsCount — число операций с последнего компактирования (телеметрия).
func (s *WALStore) OpsCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.opsCount
}
