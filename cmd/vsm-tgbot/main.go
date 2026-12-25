package main

// VSM Telegram-бот управления (VSM v5) — pure stdlib net/http, без зависимостей.
//
// Работает поверх API панели (long polling getUpdates):
//   /stats              — телеметрия сервера
//   /users              — список пользователей (имя, лимит, трафик, вкл/выкл)
//   /add <name> <gb>    — создать пользователя (лимит в ГБ, 0 = без лимита)
//   /del <name>         — удалить пользователя
//   /sub <name>         — vsm:// ссылка + QR-картинка
//   /reload             — горячая перезагрузка конфига+TLS
//
// Доступ: только chat_id из allowedChatIds (запятая в конфиге бота).
// Конфиг (JSON или флаги): panelURL, panelUsername, panelPassword, botToken,
// allowedChatIds.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// tgBotConfig — конфиг бота.
type tgBotConfig struct {
	PanelURL       string  `json:"panelUrl"`
	PanelUsername  string  `json:"panelUsername"`
	PanelPassword  string  `json:"panelPassword"`
	BotToken       string  `json:"botToken"`
	AllowedChatIDs []int64 `json:"allowedChatIds"`
}

// tgUpdate — событие long polling (минимальный срез Telegram API).
type tgUpdate struct {
	UpdateID int64 `json:"update_id"`
	Message  *struct {
		Chat struct {
			ID int64 `json:"id"`
		} `json:"chat"`
		Text string `json:"text"`
	} `json:"message"`
}

// panelClient — HTTP-клиент панели с cookie-сессией.
type panelClient struct {
	base     string
	username string
	password string
	hc       *http.Client
	cookie   string
}

func newPanelClient(base, username, password string) *panelClient {
	return &panelClient{
		base:     strings.TrimRight(base, "/"),
		username: username,
		password: password,
		hc:       &http.Client{Timeout: 15 * time.Second},
	}
}

// login — POST /api/login, запоминает cookie сессии.
func (c *panelClient) login() error {
	body, _ := json.Marshal(map[string]string{"username": c.username, "password": c.password})
	resp, err := c.hc.Post(c.base+"/api/login", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("panel login: status %d", resp.StatusCode)
	}
	for _, ck := range resp.Cookies() {
		if ck.Name == "vsm_panel_session" {
			c.cookie = ck.Value
		}
	}
	if c.cookie == "" {
		return fmt.Errorf("panel login: no session cookie")
	}
	return nil
}

// api — авторизованный запрос к панели (перелогин при 401).
func (c *panelClient) api(method, path string, body io.Reader, out any) error {
	for attempt := 0; attempt < 2; attempt++ {
		if c.cookie == "" {
			if err := c.login(); err != nil {
				return err
			}
		}
		req, err := http.NewRequest(method, c.base+path, body)
		if err != nil {
			return err
		}
		req.Header.Set("Cookie", "vsm_panel_session="+c.cookie)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.hc.Do(req)
		if err != nil {
			return err
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			c.cookie = ""
			continue // перелогин и повтор
		}
		if resp.StatusCode >= 300 {
			return fmt.Errorf("panel %s: status %d: %s", path, resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		if out != nil {
			if err := json.Unmarshal(raw, out); err != nil {
				return fmt.Errorf("panel %s: bad json: %w", path, err)
			}
		}
		return nil
	}
	return fmt.Errorf("panel %s: unauthorized after relogin", path)
}

// tgAPI — вызов Telegram Bot API (sendMessage / sendPhoto / getUpdates).
func tgAPI(token, method string, params any) (json.RawMessage, error) {
	raw, _ := json.Marshal(params)
	resp, err := http.Post(
		fmt.Sprintf("https://api.telegram.org/bot%s/%s", token, method),
		"application/json", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	var envelope struct {
		OK          bool            `json:"ok"`
		Description string          `json:"description"`
		Result      json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, fmt.Errorf("tg %s: bad response: %w", method, err)
	}
	if !envelope.OK {
		return nil, fmt.Errorf("tg %s: %s", method, envelope.Description)
	}
	return envelope.Result, nil
}

// sendMessage — текст в чат.
func sendMessage(token string, chatID int64, text string) {
	_, _ = tgAPI(token, "sendMessage", map[string]any{
		"chat_id": chatID,
		"text":    text,
	})
}

// sendPhotoBytes — QR-картинка в чат (multipart sendPhoto).
func sendPhotoBytes(token string, chatID int64, png []byte, caption string) {
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		defer pw.Close()
		part, err := mw.CreateFormFile("photo", "qr.png")
		if err == nil {
			_, _ = part.Write(png)
		}
		_ = mw.WriteField("chat_id", strconv.FormatInt(chatID, 10))
		if caption != "" {
			_ = mw.WriteField("caption", caption)
		}
		_ = mw.Close()
	}()
	resp, err := http.Post(fmt.Sprintf("https://api.telegram.org/bot%s/sendPhoto", token), mw.FormDataContentType(), pr)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
}

// handleCommand — разбор и исполнение команды. Чистая диспетчеризация:
// возвращает текст ответа и (для /sub) PNG QR.
func handleCommand(pc *panelClient, text string) (reply string, qrPNG []byte) {
	parts := strings.Fields(strings.TrimSpace(text))
	if len(parts) == 0 || !strings.HasPrefix(parts[0], "/") {
		return "Команды: /stats, /users, /add <name> <gb>, /del <name>, /sub <name>, /reload", nil
	}
	cmd := strings.SplitN(parts[0], "@", 2)[0]
	args := parts[1:]

	switch cmd {
	case "/stats":
		return cmdStats(pc), nil
	case "/users":
		return cmdUsers(pc), nil
	case "/add":
		return cmdAdd(pc, args), nil
	case "/del":
		return cmdDel(pc, args), nil
	case "/sub":
		return cmdSub(pc, args)
	case "/reload":
		return cmdReload(pc), nil
	case "/start", "/help":
		return "VSM Control бот. Команды: /stats, /users, /add <name> <gb>, /del <name>, /sub <name>, /reload", nil
	default:
		return "Неизвестная команда. /help — список.", nil
	}
}

// cmdStats — GET /api/stats -> краткая сводка.
func cmdStats(pc *panelClient) string {
	var res struct {
		Telemetry struct {
			ActiveSessions int64 `json:"activeSessions"`
			ActiveStreams  int64 `json:"activeStreams"`
			TotalUpBytes   int64 `json:"totalUpBytes"`
			TotalDnBytes   int64 `json:"totalDnBytes"`
			ProbesBlocked  int64 `json:"probesBlocked"`
			HandshakesOK   int64 `json:"handshakesOk"`
			HandshakesFail int64 `json:"handshakesFail"`
			UptimeSec      int64 `json:"uptimeSec"`
		} `json:"telemetry"`
		System struct {
			TotalUsers   int `json:"totalUsers"`
			EnabledUsers int `json:"enabledUsers"`
		} `json:"system"`
	}
	if err := pc.api(http.MethodGet, "/api/stats", nil, &res); err != nil {
		return "Ошибка: " + err.Error()
	}
	return fmt.Sprintf(
		"Аптайм: %d ч %d мин\nПользователи: %d (%d вкл)\nСессии: %d, потоков: %d\nТрафик: ↑%.1f ГБ ↓%.1f ГБ\nHandshakes: ok=%d fail=%d\nПробы заблокированы: %d",
		res.Telemetry.UptimeSec/3600, (res.Telemetry.UptimeSec%3600)/60,
		res.System.TotalUsers, res.System.EnabledUsers,
		res.Telemetry.ActiveSessions, res.Telemetry.ActiveStreams,
		float64(res.Telemetry.TotalUpBytes)/(1<<30), float64(res.Telemetry.TotalDnBytes)/(1<<30),
		res.Telemetry.HandshakesOK, res.Telemetry.HandshakesFail,
		res.Telemetry.ProbesBlocked)
}

// cmdUsers — GET /api/users -> список.
func cmdUsers(pc *panelClient) string {
	var res struct {
		Users []struct {
			Name              string `json:"name"`
			TrafficLimitBytes int64  `json:"traffic_limit_bytes"`
			TrafficUsedBytes  int64  `json:"traffic_used_bytes"`
			Enabled           *bool  `json:"enabled"`
		} `json:"users"`
	}
	if err := pc.api(http.MethodGet, "/api/users", nil, &res); err != nil {
		return "Ошибка: " + err.Error()
	}
	if len(res.Users) == 0 {
		return "Пользователей нет."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Пользователи (%d):\n", len(res.Users))
	for _, u := range res.Users {
		state := "вкл"
		if u.Enabled != nil && !*u.Enabled {
			state = "выкл"
		}
		used := float64(u.TrafficUsedBytes) / (1 << 30)
		if u.TrafficLimitBytes > 0 {
			fmt.Fprintf(&b, "• %s [%s] %.2f/%.0f ГБ\n", u.Name, state, used, float64(u.TrafficLimitBytes)/(1<<30))
		} else {
			fmt.Fprintf(&b, "• %s [%s] %.2f ГБ (без лимита)\n", u.Name, state, used)
		}
	}
	return b.String()
}

// cmdAdd — POST /api/users {name, traffic_limit_bytes}.
func cmdAdd(pc *panelClient, args []string) string {
	if len(args) < 1 {
		return "Формат: /add <name> <gb>  (gb=0 — без лимита)"
	}
	name := args[0]
	gb := 0
	if len(args) > 1 {
		n, err := strconv.Atoi(args[1])
		if err != nil || n < 0 {
			return "gb должен быть неотрицательным числом"
		}
		gb = n
	}
	body, _ := json.Marshal(map[string]any{
		"name":                name,
		"traffic_limit_bytes": int64(gb) * (1 << 30),
	})
	err := pc.api(http.MethodPost, "/api/users", bytes.NewReader(body), nil)
	if err != nil {
		return "Ошибка: " + err.Error()
	}
	return fmt.Sprintf("Пользователь %s создан (лимит %d ГБ).", name, gb)
}

// cmdDel — DELETE /api/users/<name>.
func cmdDel(pc *panelClient, args []string) string {
	if len(args) < 1 {
		return "Формат: /del <name>"
	}
	err := pc.api(http.MethodDelete, "/api/users/"+url.PathEscape(args[0]), nil, nil)
	if err != nil {
		return "Ошибка: " + err.Error()
	}
	return fmt.Sprintf("Пользователь %s удалён.", args[0])
}

// cmdSub — GET /api/users/<name>/config -> vsm:// + QR.
func cmdSub(pc *panelClient, args []string) (string, []byte) {
	if len(args) < 1 {
		return "Формат: /sub <name>", nil
	}
	var res struct {
		VSMURI    string `json:"vsmUri"`
		QRDataURL string `json:"qrDataUrl"`
	}
	err := pc.api(http.MethodGet, "/api/users/"+url.PathEscape(args[0])+"/config", nil, &res)
	if err != nil {
		return "Ошибка: " + err.Error(), nil
	}
	return res.VSMURI, dataURLToPNG(res.QRDataURL)
}

// cmdReload — POST /api/reload.
func cmdReload(pc *panelClient) string {
	err := pc.api(http.MethodPost, "/api/reload", nil, nil)
	if err != nil {
		return "Ошибка: " + err.Error()
	}
	return "Конфиг + TLS перезагружены (hot-reload)."
}

// dataURLToPNG — извлечение PNG-байт из data:image/png;base64,....
func dataURLToPNG(dataURL string) []byte {
	const prefix = "data:image/png;base64,"
	if !strings.HasPrefix(dataURL, prefix) {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(dataURL, prefix))
	if err != nil {
		return nil
	}
	return raw
}

func main() {
	cfgPath := flag.String("config", "tgbot.json", "Path to tgbot config JSON")
	panelURL := flag.String("panel", "http://127.0.0.1:9090", "Panel base URL")
	panelUser := flag.String("user", "admin", "Panel username")
	panelPass := flag.String("pass", "", "Panel password")
	botToken := flag.String("token", "", "Telegram bot token")
	chats := flag.String("chats", "", "Allowed chat IDs, comma-separated")
	flag.Parse()

	cfg := tgBotConfig{
		PanelURL:      *panelURL,
		PanelUsername: *panelUser,
		PanelPassword: *panelPass,
		BotToken:      *botToken,
	}
	if raw, err := os.ReadFile(*cfgPath); err == nil {
		_ = json.Unmarshal(raw, &cfg)
	}
	if cfg.BotToken == "" || cfg.PanelPassword == "" {
		log.Fatal("tgbot: botToken и panelPassword обязательны (флаги -token/-pass или tgbot.json)")
	}
	if *chats != "" {
		cfg.AllowedChatIDs = nil
		for _, s := range strings.Split(*chats, ",") {
			if id, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
				cfg.AllowedChatIDs = append(cfg.AllowedChatIDs, id)
			}
		}
	}
	allowed := make(map[int64]bool, len(cfg.AllowedChatIDs))
	for _, id := range cfg.AllowedChatIDs {
		allowed[id] = true
	}

	pc := newPanelClient(cfg.PanelURL, cfg.PanelUsername, cfg.PanelPassword)
	if err := pc.login(); err != nil {
		log.Printf("tgbot: panel login: %v (продолжаю, перелогин на первом запросе)", err)
	}

	log.Printf("tgbot: long polling запущен (%d доверенных чатов)", len(allowed))
	offset := int64(0)
	for {
		res, err := tgAPI(cfg.BotToken, "getUpdates", map[string]any{
			"offset":          offset + 1,
			"timeout":         30,
			"allowed_updates": []string{"message"},
		})
		if err != nil {
			log.Printf("tgbot: getUpdates: %v", err)
			time.Sleep(3 * time.Second)
			continue
		}
		var updates []tgUpdate
		if err := json.Unmarshal(res, &updates); err != nil {
			continue
		}
		for _, u := range updates {
			if u.UpdateID >= offset {
				offset = u.UpdateID
			}
			if u.Message == nil {
				continue
			}
			chatID := u.Message.Chat.ID
			if !allowed[chatID] {
				continue // чужой чат молча игнорируется
			}
			reply, qr := handleCommand(pc, u.Message.Text)
			sendMessage(cfg.BotToken, chatID, reply)
			if len(qr) > 0 {
				sendPhotoBytes(cfg.BotToken, chatID, qr, "")
			}
		}
	}
}
