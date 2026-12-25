package panel

// Prometheus /metrics (VSM v4) — текстовый exposition (OpenMetrics-совместимый)
// без зависимости от prometheus/client_golang: один GET возвращает plain-text.
//
// Авторизация: cookie панели (та же сессия, что у requireAuth) ИЛИ
// Authorization: Bearer <metricsToken> (PanelSettings.MetricsToken).

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"strings"
)

// metricsTokenOK проверяет Bearer-токен против конфига панели (constant-time).
func (p *Panel) metricsTokenOK(token string) bool {
	token = strings.TrimSpace(token)
	if token == "" {
		return false
	}
	cfg := p.edge.Config()
	expected := strings.TrimSpace(cfg.Panel.MetricsToken)
	if expected == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(expected)) == 1
}

// handleMetrics — GET /metrics с авторизацией по cookie или Bearer-токену.
func (p *Panel) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	authorized := false
	if ck, err := r.Cookie(cookieName); err == nil && ck.Value != "" {
		p.mu.Lock()
		key := p.sessionKey
		p.mu.Unlock()
		_, ok := verifySessionToken(ck.Value, key)
		authorized = ok
	}
	if !authorized {
		auth := r.Header.Get("Authorization")
		if token, ok := strings.CutPrefix(auth, "Bearer "); ok && p.metricsTokenOK(token) {
			authorized = true
		}
	}
	if !authorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="vsm-metrics"`)
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	w.Header().Set("Content-Type", "text/plain; version=1.0.0; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(p.MetricsExposition()))
}

// MetricsExposition собирает текстовый exposition из телеметрии edge-сервера.
// Чистый текст, OpenMetrics-совместимые имена и типы.
func (p *Panel) MetricsExposition() string {
	tel := p.edge.Telemetry()
	hs := p.edge.Handshakes()

	var b strings.Builder
	fmt.Fprintf(&b, "# TYPE vsm_uptime_seconds gauge\n")
	fmt.Fprintf(&b, "vsm_uptime_seconds %d\n", tel.UptimeSec)

	fmt.Fprintf(&b, "# TYPE vsm_active_sessions gauge\n")
	for _, t := range []struct{ label string }{{"ws"}, {"stream-one"}, {"packet-up"}} {
		fmt.Fprintf(&b, "vsm_active_sessions{transport=%q} %d\n", t.label, tel.TransportSessions[t.label])
	}

	fmt.Fprintf(&b, "# TYPE vsm_handshakes_total counter\n")
	fmt.Fprintf(&b, "vsm_handshakes_total{mode=%q,result=%q} %d\n", "classic", "ok", hs.ClassicOK)
	fmt.Fprintf(&b, "vsm_handshakes_total{mode=%q,result=%q} %d\n", "pq", "ok", hs.PQOK)
	fmt.Fprintf(&b, "vsm_handshakes_total{mode=%q,result=%q} %d\n", "classic", "fail", max64(0, hs.Fail-hs.Replay))
	fmt.Fprintf(&b, "vsm_handshakes_total{mode=%q,result=%q} %d\n", "classic", "replay", hs.Replay)

	fmt.Fprintf(&b, "# TYPE vsm_rekeys_total counter\n")
	fmt.Fprintf(&b, "vsm_rekeys_total %d\n", tel.RekeysTotal)

	fmt.Fprintf(&b, "# TYPE vsm_udp_nat_bindings_active gauge\n")
	fmt.Fprintf(&b, "vsm_udp_nat_bindings_active %d\n", tel.UDPNATBindings)

	fmt.Fprintf(&b, "# TYPE vsm_active_probes_blocked_total counter\n")
	fmt.Fprintf(&b, "vsm_active_probes_blocked_total %d\n", tel.ProbesBlocked)

	fmt.Fprintf(&b, "# TYPE vsm_ssrf_blocked_total counter\n")
	fmt.Fprintf(&b, "vsm_ssrf_blocked_total %d\n", tel.SSRFBlocked)

	fmt.Fprintf(&b, "# TYPE vsm_adblock_blocked_total counter\n")
	fmt.Fprintf(&b, "vsm_adblock_blocked_total %d\n", tel.AdblockBlocked)

	fmt.Fprintf(&b, "# TYPE vsm_iplimit_rejected_total counter\n")
	fmt.Fprintf(&b, "vsm_iplimit_rejected_total %d\n", tel.IPLimitRejected)

	fmt.Fprintf(&b, "# TYPE vsm_bytes_total counter\n")
	fmt.Fprintf(&b, "vsm_bytes_total{direction=%q} %d\n", "tx", tel.TotalDnBytes) // сервер -> клиент
	fmt.Fprintf(&b, "vsm_bytes_total{direction=%q} %d\n", "rx", tel.TotalUpBytes) // клиент -> сервер

	return b.String()
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
