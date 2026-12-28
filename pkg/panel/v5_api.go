package panel

// VSM v5 API-эндпоинты панели: кластерный sync, аудит, бэкап/now,
// сброс устройств, TOTP-настройки (генерация секрета + otpauth:// QR).

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"
)

// registerV5Routes — маршруты v5 (вызывается из Handler).
func (p *Panel) registerV5Routes(mux *http.ServeMux) {
	// Кластерный sync — БЕЗ requireAuth (авторизация = HMAC-подпись дельты).
	// p.cluster читается под мьютексом на каждый запрос: PUT /api/settings
	// пересоздаёт менеджер (hot-reapply), замыкание обязано видеть актуальный.
	mux.HandleFunc("/api/cluster/sync", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		cs := p.cluster
		p.mu.Unlock()
		cs.HandleSync(p, w, r)
	})
	mux.HandleFunc("/api/audit", p.requireAuth(p.handleAudit))
	mux.HandleFunc("/api/backup/now", p.requireAuth(p.handleBackupNow))
	mux.HandleFunc("/api/totp/setup", p.requireAuth(p.handleTOTPSetup))
	mux.HandleFunc("/api/totp/verify", p.requireAuth(p.handleTOTPVerify))
}

// handleAudit — GET /api/audit[?action=login&limit=200]: кольцевой буфер аудита.
func (p *Panel) handleAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	limit := 200
	if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
		if n := parseIntSafe(v, limit); n > 0 {
			limit = n
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"entries": p.audit.Entries(limit, r.URL.Query().Get("action")),
	})
}

// handleBackupNow — POST /api/backup/now: внеплановый зашифрованный бэкап.
func (p *Panel) handleBackupNow(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	name, err := p.backups.CreateNow(p.edge.Config())
	if err != nil {
		_ = p.audit.Record(reqIP(r), "backup", "", reqIP(r), "failed: "+err.Error())
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = p.audit.Record(cfgUsername(p), "backup", name, reqIP(r), "manual encrypted backup created")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "file": name})
}

// handleTOTPSetup — POST /api/totp/setup: генерирует временный секрет TOTP
// (в памяти, без включения 2FA до подтверждения валидным кодом в /api/totp/verify)
// и возвращает otpauth:// URI + QR data-url. С disable=true выключает 2FA.
func (p *Panel) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Disable bool `json:"disable"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	cfg := p.edge.Config()
	if req.Disable {
		p.pendingTOTPSecret = ""
		cfg.Panel.TOTPEnabled = false
		cfg.Panel.TOTPSecret = ""
		if err := p.saveConfigLocked(cfg); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = p.audit.Record(cfg.Panel.Username, "config", "totp", reqIP(r), "2FA disabled")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": false})
		return
	}
	secret, err := GenerateTOTPSecret()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Сохраняем секрет только как pending: 2FA НЕ включится, пока админ
	// не подтвердит его валидным 6-значным кодом в /api/totp/verify.
	p.pendingTOTPSecret = secret
	uri := TOTPProvisioningURI(secret, cfg.Panel.Username, "VSM Control")
	qrDataURL := ""
	if png, qerr := qrcode.Encode(uri, qrcode.Medium, 220); qerr == nil {
		qrDataURL = "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"enabled":    cfg.Panel.TOTPEnabled,
		"pending":    true,
		"secret":     secret,
		"otpauthUri": uri,
		"qrDataUrl":  qrDataURL,
	})
}

// handleTOTPVerify — POST /api/totp/verify {code}: проверяет 6-значный код.
// Если есть ожидающий подтверждения секрет (pendingTOTPSecret) и код верный —
// только тогда включает 2FA и сохраняет секрет в server.json. При неверном коде
// возвращает 401 и НЕ включает 2FA.
func (p *Panel) handleTOTPVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	cfg := p.edge.Config()
	if p.pendingTOTPSecret != "" {
		if !VerifyTOTP(p.pendingTOTPSecret, req.Code, time.Now()) {
			writeErr(w, http.StatusUnauthorized, "неверный код TOTP — 2FA не включена")
			return
		}
		cfg.Panel.TOTPEnabled = true
		cfg.Panel.TOTPSecret = p.pendingTOTPSecret
		p.pendingTOTPSecret = ""
		if err := p.saveConfigLocked(cfg); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = p.audit.Record(cfg.Panel.Username, "config", "totp", reqIP(r), "2FA enabled (TOTP verified)")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": true})
		return
	}
	if !cfg.Panel.TOTPEnabled || !VerifyTOTP(cfg.Panel.TOTPSecret, req.Code, time.Now()) {
		writeErr(w, http.StatusUnauthorized, "неверный код TOTP")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": true})
}

// parseIntSafe — atoi без паники; невалидное -> def.
func parseIntSafe(s string, def int) int {
	n := 0
	if s == "" {
		return def
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return def
		}
		n = n*10 + int(c-'0')
		if n > 1_000_000 {
			return def
		}
	}
	if n == 0 {
		return def
	}
	return n
}

// cfgUsername — имя админа из конфига (для аудита).
func cfgUsername(p *Panel) string {
	return p.edge.Config().Panel.Username
}
