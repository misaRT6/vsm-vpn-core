package panel

// Зашифрованный авто-бэкап (VSM v5).
//
// Формат: AES-256-GCM, ключ = scrypt(backupPassphrase, salt, N=32768, r=8, p=1).
// Файл: MAGIC "VSMBAK1" || salt(16) || nonce(12) || ciphertext+tag.
// Расписание: backupIntervalHours (0 = выключено) — бэкап конфига в backups/
// с ротацией (держим backupKeep последних). POST /api/backup/now — внеплановый.
// Опционально: отправка в Telegram (sendDocument) или HTTP PUT (S3 presigned).

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/scrypt"

	"vsm-core/pkg/vsm"
)

// backupMagic — версия формата (смена формата = смена магии).
var backupMagic = []byte("VSMBAK1")

const (
	backupSaltLen  = 16
	backupNonceLen = 12
	backupKeep     = 14 // ротация: сколько последних бэкапов держим
	backupUploadTO = 60 * time.Second
)

// BackupTarget — alias типа из pkg/vsm (конфиг сервера держит цели).
type BackupTarget = vsm.BackupTarget

// BackupManager — расписание, шифрование, ротация, отправка.
type BackupManager struct {
	passphrase string
	intervalH  int
	targets    []BackupTarget
	dir        string // backups/ рядом с configPath
	client     *http.Client
	// stop — закрытием гасит RunScheduler (настройки бэкапа меняются из
	// панели hot-reload'ом: старый цикл обязан остановиться до нового).
	stop     chan struct{}
	stopOnce sync.Once
}

// closedBackupStop — заглушка для zero-value менеджеров (тестовые литералы):
// «остановленный» канал, чтобы stopped() не инициализировал поле лениво —
// тот вариант гонялся с Stop() (нашёл race-детектор).
var closedBackupStop = func() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()

// NewBackupManager — dir пуст -> backups/ рядом с configPath.
func NewBackupManager(configPath, passphrase string, intervalHours int, targets []BackupTarget) *BackupManager {
	dir := "backups"
	if configPath != "" {
		dir = filepath.Join(filepath.Dir(configPath), "backups")
	}
	return &BackupManager{
		passphrase: passphrase,
		intervalH:  intervalHours,
		targets:    targets,
		dir:        dir,
		client:     &http.Client{Timeout: backupUploadTO},
		stop:       make(chan struct{}), // создаётся жадно: ленивая инициализация — гонка
	}
}

// Enabled — расписание включено и задан passphrase.
func (b *BackupManager) Enabled() bool {
	return b != nil && b.intervalH > 0 && b.passphrase != ""
}

// RunScheduler — фоновый цикл по расписанию (горутина из New панели).
// Останавливается Stop()'ом при замене менеджера новыми настройками
// (hot-reapply из панели), иначе старый цикл продолжал бы бэкапить
// по устаревшему passphrase/расписанию параллельно с новым.
func (b *BackupManager) RunScheduler(getConfig func() vsm.ServerConfig) {
	if !b.Enabled() {
		return
	}
	for {
		select {
		case <-time.After(time.Duration(b.intervalH) * time.Hour):
		case <-b.stopped():
			return
		}
		cfg := getConfig()
		if _, err := b.CreateNow(cfg); err != nil {
			// Ошибка бэкапа не роняет панель — но и не проглатывается: в лог.
			fmt.Fprintf(os.Stderr, "[vsm-panel] backup failed: %v\n", err)
		}
	}
}

// stopped — только чтение: канал создаётся жадно в NewBackupManager,
// zero-value менеджеры получают заранее закрытый канал.
func (b *BackupManager) stopped() <-chan struct{} {
	if b.stop == nil {
		return closedBackupStop
	}
	return b.stop
}

// Stop — останавливает фоновый цикл расписания (идемпотентно).
func (b *BackupManager) Stop() {
	if b == nil {
		return
	}
	b.stopOnce.Do(func() {
		if b.stop != nil {
			close(b.stop)
		}
	})
}

// EncryptBackup — AES-256-GCM (scrypt ключ из passphrase). Чистая функция
// (детерминированный salt/nonce передаются тестами через параметры ниже).
func EncryptBackup(passphrase string, plaintext []byte) ([]byte, error) {
	salt := make([]byte, backupSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("backup salt: %w", err)
	}
	nonce := make([]byte, backupNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("backup nonce: %w", err)
	}
	out, err := encryptBackupWith(salt, nonce, passphrase, plaintext)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// encryptBackupWith — ядро шифрования с инъекцией salt/nonce (тестируемость).
func encryptBackupWith(salt, nonce []byte, passphrase string, plaintext []byte) ([]byte, error) {
	key, err := scrypt.Key([]byte(passphrase), salt, scryptN, scryptR, scryptP, scryptKeyLen)
	if err != nil {
		return nil, fmt.Errorf("backup scrypt: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("backup aes: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("backup gcm: %w", err)
	}
	out := make([]byte, 0, len(backupMagic)+len(salt)+len(nonce)+len(plaintext)+gcm.Overhead())
	out = append(out, backupMagic...)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, plaintext, nil)
	return out, nil
}

// DecryptBackup — обратная операция (восстановление из файла).
func DecryptBackup(passphrase string, blob []byte) ([]byte, error) {
	hdr := len(backupMagic) + backupSaltLen + backupNonceLen
	if len(blob) < hdr+16 {
		return nil, fmt.Errorf("backup: file too small")
	}
	if string(blob[:len(backupMagic)]) != string(backupMagic) {
		return nil, fmt.Errorf("backup: bad magic")
	}
	salt := blob[len(backupMagic) : len(backupMagic)+backupSaltLen]
	nonce := blob[len(backupMagic)+backupSaltLen : hdr]
	ct := blob[hdr:]
	key, err := scrypt.Key([]byte(passphrase), salt, scryptN, scryptR, scryptP, scryptKeyLen)
	if err != nil {
		return nil, fmt.Errorf("backup scrypt: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("backup aes: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("backup gcm: %w", err)
	}
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("backup: decrypt (wrong passphrase?)")
	}
	return pt, nil
}

// CreateNow — создаёт зашифрованный бэкап конфига: файл в backups/ + ротация
// + опциональная отправка. Возвращает имя файла.
func (b *BackupManager) CreateNow(cfg vsm.ServerConfig) (string, error) {
	if b == nil || b.passphrase == "" {
		return "", fmt.Errorf("backup: backupPassphrase not set")
	}
	plaintext, err := json.Marshal(cfg)
	if err != nil {
		return "", fmt.Errorf("backup marshal: %w", err)
	}
	blob, err := EncryptBackup(b.passphrase, plaintext)
	if err != nil {
		return "", err
	}
	name := fmt.Sprintf("vsm-backup-%s.bak", time.Now().UTC().Format("20060102-150405"))
	if err := os.MkdirAll(b.dir, 0o700); err != nil {
		return "", fmt.Errorf("backup dir: %w", err)
	}
	full := filepath.Join(b.dir, name)
	if err := os.WriteFile(full, blob, 0o600); err != nil {
		return "", fmt.Errorf("backup write: %w", err)
	}
	if err := b.rotate(); err != nil {
		return name, fmt.Errorf("backup rotate: %w", err)
	}
	// Отправка вовне — ошибка не валит бэкап (файл уже на диске), но возвращается.
	for _, t := range b.targets {
		if err := b.upload(t, full); err != nil {
			return name, fmt.Errorf("backup upload (%s): %w", t.Kind, err)
		}
	}
	return name, nil
}

// rotate — оставляем backupKeep последних бэкапов (по имени = по времени).
func (b *BackupManager) rotate() error {
	entries, err := filepath.Glob(filepath.Join(b.dir, "vsm-backup-*.bak"))
	if err != nil {
		return err
	}
	if len(entries) <= backupKeep {
		return nil
	}
	sort.Strings(entries)
	for _, old := range entries[:len(entries)-backupKeep] {
		if err := os.Remove(old); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// upload — отправка файла: telegram sendDocument или HTTP PUT (S3 presigned).
func (b *BackupManager) upload(t BackupTarget, fullPath string) error {
	if strings.TrimSpace(t.URL) == "" {
		return nil
	}
	f, err := os.Open(fullPath)
	if err != nil {
		return err
	}
	defer f.Close()
	switch strings.ToLower(strings.TrimSpace(t.Kind)) {
	case "telegram":
		// multipart sendDocument: URL уже содержит token и chat_id.
		pr, pw := io.Pipe()
		mw := multipart.NewWriter(pw)
		go func() {
			defer pw.Close()
			part, err := mw.CreateFormFile("document", filepath.Base(fullPath))
			if err == nil {
				_, _ = io.Copy(part, f)
			}
			_ = mw.Close()
		}()
		resp, err := b.client.Post(t.URL, mw.FormDataContentType(), pr)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if resp.StatusCode >= 300 {
			return fmt.Errorf("telegram: status %d", resp.StatusCode)
		}
		return nil
	default: // s3 / generic PUT
		req, err := http.NewRequest(http.MethodPut, t.URL, f)
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		resp, err := b.client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if resp.StatusCode >= 300 {
			return fmt.Errorf("put: status %d", resp.StatusCode)
		}
		return nil
	}
}
