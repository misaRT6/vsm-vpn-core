package camouflage

// HTTP/3 (QUIC) decoy — режим http3Decoy (VSM v4).
//
// Chrome 133 при получении Alt-Svc: h3=":443" переключает часть трафика на
// QUIC/HTTP3. Движок повторяет это поведение: при включённом режиме часть
// decoy-запросов (GET-навигация и ассеты, НЕ туннельные POST/GET) уходит по
// реальному H3 через quic-go. Туннели (XHTTP/WSS) всегда остаются на
// проверенном H2 fhttp-стеке — H3 в этом режиме только декой.
//
// Анти-фоллбэк-гарантии:
//   - handshake-таймаут 1.2 c (Chrome aborts slow QUIC): не успел — сброс на H2;
//   - при ошибке QUIC (резка UDP/443, DPI) запрет H3 кэшируется на 10 минут —
//     реконнекты не платят задержку handshake;
//   - любой сбой H3 прозрачен: запрос повторяется по штатному H2 fhttp.
//
// quic-go — чистый Go, совместим с android/arm64 CGO_ENABLED=0 и windows/amd64
// (проверяется кросс-сборкой); при будущей несовместимости достаточно удалить
// h3RealTransport — весь остальной код работает через интерфейс h3RoundTripper.

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	// h3HandshakeTimeout — Chrome aborts slow QUIC handshake (1.2 c).
	h3HandshakeTimeout = 1200 * time.Millisecond
	// h3BlockDuration — кэш «UDP/443 режется» после первой ошибки QUIC.
	h3BlockDuration = 10 * time.Minute
)

// h3RoundTripper — минимальный интерфейс H3-транспорта. Отделяет менеджер
// фоллбэков от конкретной реализации (quic-go) и позволяет подменить её в тестах.
type h3RoundTripper interface {
	RoundTrip(req *http.Request) (*http.Response, error)
}

// h3Manager — состояние H3-режима: доступность, кэш блокировки, транспорт.
type h3Manager struct {
	// blockedUntil — unix-секунды, до которых H3 считается зарезанным.
	blockedUntil atomic.Int64
	// advertised — сервер сам анонсировал h3 через Alt-Svc (как в Chrome).
	advertised atomic.Bool

	cfg Config

	mu        sync.Mutex
	transport h3RoundTripper
}

func (m *h3Manager) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	tr := m.transport
	m.transport = nil
	m.mu.Unlock()
	if c, ok := tr.(interface{ Close() error }); ok {
		_ = c.Close()
	}
}

// newH3Manager создаёт H3-менеджер. Возвращает nil, если режим невозможен
// (не-https декой) — вызыватель остаётся на H2 без изменений.
func newH3Manager(cfg Config) *h3Manager {
	if cfg.EdgeIP != "" {
		// Прямой IP-пиннинг несовместим с проверкой сертификата по SNI в QUIC
		// без insecure-режима — H3 в этом сценарии не включаем (безопаснее H2).
		return nil
	}
	return &h3Manager{cfg: cfg}
}

// noteAltSvc — реакция Chrome на Alt-Svc: h3=":443"; ma=... в ответах H2.
func (m *h3Manager) noteAltSvc(h http.Header) {
	if m == nil {
		return
	}
	for _, v := range h.Values("Alt-Svc") {
		if len(v) >= 2 && (v[0] == 'h' || v[0] == 'H') && (v[1] == '3') {
			m.advertised.Store(true)
			return
		}
	}
}

// shouldTry — стоит ли попытаться H3 для этого запроса.
func (m *h3Manager) shouldTry() bool {
	if m == nil {
		return false
	}
	now := time.Now().Unix()
	if m.blockedUntil.Load() >= now {
		return false
	}
	return true
}

// markBlocked кэширует запрет H3 на 10 минут (резка UDP/443, DPI, таймаут).
func (m *h3Manager) markBlocked() {
	if m == nil {
		return
	}
	m.blockedUntil.Store(time.Now().Add(h3BlockDuration).Unix())
}

// h3RealTransport строит QUIC-транспорт с Chrome-подобным TLS (ALPN h3).
func (m *h3Manager) h3RealTransport(host string) (h3RoundTripper, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.transport != nil {
		return m.transport, nil
	}
	tr := &http3.Transport{
		TLSClientConfig: &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: m.cfg.InsecureSkipVerify,
			NextProtos:         []string{"h3"},
			MinVersion:         tls.VersionTLS12,
		},
		QUICConfig: &quic.Config{
			MaxIdleTimeout:       30 * time.Second,
			HandshakeIdleTimeout: h3HandshakeTimeout,
			KeepAlivePeriod:      15 * time.Second,
		},
		DisableCompression: false,
	}
	m.transport = tr
	return tr, nil
}

// doDecoyH3 выполняет один декой-GET по QUIC/HTTP3. При любой ошибке —
// (nil, err): вызывающий обязан повторить по H2, а менеджер кэширует блокировку.
func (m *h3Manager) doDecoyH3(req *http.Request) (*http.Response, error) {
	if m == nil {
		return nil, errors.New("h3 disabled")
	}
	host := req.URL.Hostname()
	tr, err := m.h3RealTransport(host)
	if err != nil {
		m.markBlocked()
		return nil, err
	}
	// Handshake-таймаут 1.2 c: quic-go делает handshake лениво внутри RoundTrip.
	hCtx, cancel := context.WithTimeout(req.Context(), h3HandshakeTimeout)
	defer cancel()
	req2 := req.Clone(hCtx)
	resp, err := tr.RoundTrip(req2)
	if err != nil {
		// Любая ошибка QUIC = вероятная резка UDP/443: кэшируем запрет на 10 минут,
		// чтобы реконнекты не платили 1.2 c handshake каждый раз.
		m.markBlocked()
		return nil, err
	}
	m.noteAltSvc(resp.Header)
	return resp, nil
}
