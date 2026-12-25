package panel

// Webhook-алерты (VSM v5).
//
// alertWebhooks: [{type: telegram|discord|generic, url: ...}] — панель шлёт
// алерты при: волне Active Probes (резкий рост probesBlocked), исчерпании
// квоты пользователя, сбое кластера (edge не принял дельту), сбое CDN/TLS.
//
// Дедупликация: один и тот же alertKey не повторяется чаще cooldown 5 минут —
// webhook-канал не заливается повторами одного события.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"vsm-core/pkg/vsm"
)

// alertCooldown — минимальный интервал между повторами одного alertKey.
const alertCooldown = 5 * time.Minute

// alertHTTPTimeout — таймаут отправки webhook.
const alertHTTPTimeout = 5 * time.Second

// AlertWebhook — alias типа из pkg/vsm (конфиг сервера держит каналы).
type AlertWebhook = vsm.AlertWebhook

// Alerter — отправка webhook-алертов с дедупликацией.
type Alerter struct {
	mu       sync.Mutex
	webhooks []AlertWebhook
	lastSent map[string]time.Time // alertKey -> last send
	client   *http.Client
	nowFn    func() time.Time
}

// NewAlerter — каналы из конфига (пустой список — алерты выключены).
func NewAlerter(webhooks []AlertWebhook) *Alerter {
	return &Alerter{
		webhooks: webhooks,
		lastSent: make(map[string]time.Time),
		client:   &http.Client{Timeout: alertHTTPTimeout},
		nowFn:    time.Now,
	}
}

// Send — отправляет алерт на все каналы, если alertKey не в cooldown.
// Возвращает true, если хотя бы один канал принял алерт.
func (a *Alerter) Send(alertKey, title, text string) bool {
	if a == nil || len(a.webhooks) == 0 {
		return false
	}
	a.mu.Lock()
	if last, ok := a.lastSent[alertKey]; ok && a.nowFn().Sub(last) < alertCooldown {
		a.mu.Unlock()
		return false
	}
	a.lastSent[alertKey] = a.nowFn()
	// Чистим остывшие ключи, чтобы map не рос вечно.
	for k, last := range a.lastSent {
		if a.nowFn().Sub(last) > 24*time.Hour {
			delete(a.lastSent, k)
		}
	}
	webhooks := append([]AlertWebhook(nil), a.webhooks...)
	a.mu.Unlock()

	any := false
	for _, wh := range webhooks {
		if err := a.deliver(wh, title, text); err == nil {
			any = true
		}
	}
	return any
}

// deliver — форматирование и отправка под тип канала.
func (a *Alerter) deliver(wh AlertWebhook, title, text string) error {
	body, err := a.payload(wh.Type, title, text)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, wh.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook %s: status %d", wh.Type, resp.StatusCode)
	}
	return nil
}

// payload — тело запроса под тип канала. Чистая функция.
func (a *Alerter) payload(kind, title, text string) ([]byte, error) {
	full := title + "\n" + text
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "telegram":
		return json.Marshal(map[string]any{
			"chat_id": "", // заполняется оператором в URL: https://api.telegram.org/bot<token>/sendMessage?chat_id=...
			"text":    full,
		})
	case "discord":
		return json.Marshal(map[string]any{
			"content": full,
		})
	default: // generic JSON
		return json.Marshal(map[string]any{
			"title":   title,
			"text":    text,
			"message": full,
		})
	}
}
