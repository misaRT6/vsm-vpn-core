# 5. Кластер, мониторинг, бэкапы, Telegram-бот и CLI

## Multi-Node кластер (`master → edge`)

Позволяет управлять пользователями из одной панели (**Master**) и мгновенно синхронизировать их на несколько серверов (**Edge**):

1. Придумайте общий длинный **секрет кластера** (HMAC-SHA256).
2. На каждом **Edge**-сервере во вкладке **«Система» → «Кластер»**:
   - Выберите роль **`Edge`**.
   - Вставьте общий секрет кластера.
   - Нажмите **«Сохранить настройки (Hot-Reload)»**.
3. На **Master**-сервере:
   - Выберите роль **`Master`**.
   - Вставьте тот же секрет.
   - В поле **«Edge-узлы»** укажите URL панелей edge-серверов (по одному на строку, например `https://edge1.example.com:2053`).
   - Нажмите **«Сохранить настройки (Hot-Reload)»**.

Теперь создание, изменение и удаление клиентов на Master автоматически пушит подписанные дельты на все Edge-узлы (с защитой от replay-атак).

---

## Webhook-алерты (Telegram / Discord / Generic)

Во вкладке **«Система» → «Webhook-каналы»** нажмите **«+ Канал»**:
- **Telegram:** выберите `telegram`, URL вида:
  `https://api.telegram.org/bot<BOT_TOKEN>/sendMessage?chat_id=<CHAT_ID>`
- **Discord:** выберите `discord`, вставьте Webhook URL канала.
- **Generic:** любой HTTP POST эндпоинт (получит JSON с текстом события).

Алерты приходят при волнах active-probing, ошибках синхронизации кластера, сбоях и достижении квот (с дедупликацией не чаще 1 раза в 5 минут).

---

## Мониторинг Prometheus `/metrics` + Grafana

1. Во вкладке **«Система» → «Зашифрованные бэкапы и Prometheus /metrics»** нажмите **«Сгенер.»** рядом с полем токена и нажмите **«Сохранить настройки (Hot-Reload)»**.
2. Настройте сбор метрик в `prometheus.yml`:
   ```yaml
   scrape_configs:
     - job_name: 'vsm-edge'
       scrape_interval: 15s
       authorization:
         type: Bearer
         credentials: '<ВАШ_METRICS_TOKEN>'
       static_configs:
         - targets: ['127.0.0.1:2053']
   ```
3. Импортируйте готовый дашборд `deploy/grafana-vsm-dashboard.json` в Grafana.

Основные метрики: активные сессии и потоки, скорость Up/Down, PQ vs Classic хендшейки, Re-Keying, UDP NAT bindings, отбитые пробы (`vsm_probes_blocked_total`), SSRF, Edge AdBlock (`vsm_adblock_blocked_total`), лимиты подсетей (`vsm_iplimit_rejected_total`).

---

## Зашифрованные бэкапы (AES-256-GCM)

Во вкладке **«Система»**:
- Задайте **Passphrase бэкапа** и **интервал авто-бэкапа** в часах (например `24` — раз в сутки).
- Нажмите **«Сохранить настройки (Hot-Reload)»**.
- Бэкапы шифруются через `scrypt + AES-256-GCM` и сохраняются в `configs/backups/` (авторотация — хранятся 14 последних).
- Кнопка **«Сделать бэкап сейчас»** создаёт внеплановый снимок немедленно.

---

## Telegram-бот управления (`vsm-tgbot`)

Позволяет выдавать ключи, проверять статус сервера и кикать сессии прямо из Telegram:

```bash
export VSM_BOT_TOKEN="123456:ABC-DEF..."
export VSM_PANEL_URL="http://127.0.0.1:2053"
export VSM_PANEL_USER="admin"
export VSM_PANEL_PASS="your-strong-password"
export VSM_ADMIN_IDS="123456789"
./bin/vsm-tgbot
```

---

## CLI-клиент и диагностика (`vsm-client probe`)

### Подключение по конфигу (локальный SOCKS5)
```bash
./bin/vsm-client -config ./vsm-client-user.json
```

### Быстрая проверка CDN / домена (`probe`)
Проверяет DNS/DoH, TLS/SNI, поддержку HTTP/2, ECH, скорость и задержку домена или CDN:
```bash
./bin/vsm-client probe -url https://cdn.example.com
```
