package panel

// Динамические TLS-сертификаты (VSM v4 hot-reload).
//
// tls.Config.GetCertificate резолвит сертификат на каждом handshake, поэтому
// смена *tls.Certificate под атомарным указателем обновляет его для новых
// соединений БЕЗ перезапуска листенера и БЕЗ разрыва уже установленных
// сессий (живые TLS-конны не пересогласовываются).

import (
	"crypto/tls"
	"fmt"
	"os"
	"sync/atomic"
	"time"
)

// DynamicCertManager — горячая перезагрузка TLS-сертификата с диска.
type DynamicCertManager struct {
	certPath string
	keyPath  string

	cert     atomic.Pointer[tls.Certificate]
	loadedAt atomic.Int64 // unix sec
}

// NewDynamicCertManager загружает сертификат и возвращает менеджер.
// certPath/keyPath пустые — nil (сервер работает без TLS-терминации).
func NewDynamicCertManager(certPath, keyPath string) (*DynamicCertManager, error) {
	if certPath == "" || keyPath == "" {
		return nil, nil
	}
	m := &DynamicCertManager{certPath: certPath, keyPath: keyPath}
	if err := m.Reload(); err != nil {
		return nil, err
	}
	return m, nil
}

// Reload перечитывает сертификат/ключ с диска и атомарно подменяет их.
// Живые соединения не затрагиваются; новые handshake получают новый сертификат.
func (m *DynamicCertManager) Reload() error {
	if m == nil {
		return nil
	}
	cert, err := tls.LoadX509KeyPair(m.certPath, m.keyPath)
	if err != nil {
		return fmt.Errorf("tls reload: %w", err)
	}
	m.cert.Store(&cert)
	m.loadedAt.Store(time.Now().Unix())
	return nil
}

// GetCertificate — обработчик tls.Config.GetCertificate.
func (m *DynamicCertManager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	c := m.cert.Load()
	if c == nil {
		return nil, fmt.Errorf("no certificate loaded")
	}
	return c, nil
}

// LoadedAt — время последней (пере)загрузки сертификата (unix sec).
func (m *DynamicCertManager) LoadedAt() int64 {
	if m == nil {
		return 0
	}
	return m.loadedAt.Load()
}

// Paths — текущие пути сертификата/ключа.
func (m *DynamicCertManager) Paths() (cert, key string) {
	if m == nil {
		return "", ""
	}
	return m.certPath, m.keyPath
}

// SetPaths обновляет пути (следующий Reload перечитает новые файлы).
func (m *DynamicCertManager) SetPaths(certPath, keyPath string) {
	if m == nil {
		return
	}
	m.certPath = certPath
	m.keyPath = keyPath
}

// ensureCertOnDisk проверяет существование файлов сертификата (для /api/reload).
func ensureCertOnDisk(certPath, keyPath string) error {
	for _, p := range []string{certPath, keyPath} {
		if _, err := os.Stat(p); err != nil {
			return fmt.Errorf("tls file %s: %w", p, err)
		}
	}
	return nil
}
