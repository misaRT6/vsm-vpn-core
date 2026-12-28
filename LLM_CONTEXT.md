# VSM v5 — Полный контекст проекта для ИИ (LLM Context)

> **Как использовать этот файл:** прикрепите `LLM_CONTEXT.md` в чат любой нейросети (ChatGPT, Claude, Gemini, DeepSeek и т.д.) и задайте свой вопрос по настройке, деплою, доработке или отладке VSM. После прочтения этого файла ИИ полностью понимает архитектуру, конфиги, API и подводные камни проекта.

---

## 1. Что такое VSM v5

**VSM (Video Segment Masking) v5** — высокопроизводительный VPN-протокол, сервер (`vsm-edge`), CLI-клиент (`vsm-client`) и Telegram-бот (`vsm-tgbot`) на **Go 1.24+**.
Главная идея: трафик маскируется под обычный браузер, открывающий живой сайт-приманку (видео-сегменты `.m3u8`/`.ts`, ассеты, чат), и устойчиво работает за буферизирующими CDN (Яндекс CDN / Gcore, cdnnow!, CDNvideo, TurboFlair, Cloudflare).

- **Репозиторий:** `https://github.com/misaRT6/vsm-vpn-core`
- **Бинарники:**
  - `cmd/vsm-edge` — сервер + встроенная веб-панель (`embed.FS` из `pkg/panel/web/`)
  - `cmd/vsm-client` — CLI-клиент (локальный SOCKS5) + утилита диагностики `vsm-client probe`
  - `cmd/vsm-tgbot` — Telegram-бот управления панелью
- **Сборка:** `Go 1.24+` (обязателен для стандартного `crypto/mlkem`).

---

## 2. Структура пакетов

| Путь | Назначение |
|---|---|
| `pkg/proto/` | Криптография и фрейминг: X25519 + **ML-KEM-768** PQ-гибрид, ChaCha20-Poly1305 AEAD, In-Session Re-Keying Ratchet, `NonceCache` (anti-replay 65k), постоянное время проверки PSK, Adaptive ML-DPI Shaper (`off`/`balanced`/`stealth`), `userTag` без статичных magic-байт |
| `pkg/camouflage/` | Браузерный движок: `uTLS` + Akamai HTTP/2 `SETTINGS` + `CookieJar`, согласованные профили (`chrome133`, `firefox135`, `safari18`, `random`), TLS 1.3 0-RTT Session Resumption (`OmitEmptyPsk: true`), TLS SNI Fragmentation, ECH поверх DoH, Domain Fronting (`Host`/`:authority`), HTTP/3 (QUIC) Decoy с H2-фоллбэком, EcoCache, Background Chaff, Марковский JSON-пресет (`preset.go`), сканер приманки (`ProbeDecoySite`) |
| `pkg/vsm/` | Ядро клиента и сервера: `EdgeServer`, `Client`, 3 транспорта (`xhttp/packet-up`, `xhttp/stream-one`, `ws`), Zero-Drop Session Resumption, Multi-CDN failover, Yamux мультиплексирование, UDP Full-Cone NAT (`udp.go`), SSRF & Outbound ACL, Edge AdBlock (`adblock.go`), Outbound Rules SOCKS5/WARP, лимиты `/24` подсетей, Graceful Draining |
| `pkg/panel/` | Веб-панель управления + REST API: cookie-сессии + 2FA TOTP (RFC 6238, двухфазная активация через `pendingTOTPSecret`), O(1) WAL-хранилище пользователей (`store.go`, 200k+ клиентов), Prometheus `/metrics` (`metrics.go`), Multi-Node кластер `master → edge` (HMAC-SHA256 + anti-replay), Webhook-алерты, зашифрованные `scrypt + AES-256-GCM` бэкапы, Audit Log, Dynamic TLS Hot-Reload (`SIGHUP` + `/api/reload`) |
| `pkg/panel/web/` | Фронтенд панели (`index.html`, `app.js`, `styles.css`), встраивается в бинарник через `//go:embed` |
| `deploy/` | `deploy.sh` (systemd), `docker-compose.prod.yml`, `grafana-vsm-dashboard.json` |
| `docs/` | Пошаговые гайды пользователя (`01`–`05`) |

---

## 3. Транспорты и работа за CDN

| Режим (`transport` / `xhttpMode`) | Как работает | Когда использовать |
|---|---|---|
| `xhttp` / `packet-up` | Uplink: серия независимых POST (flush 10 мс); Downlink: ротируемый GET каждые 45–`packetDownlinkMaxSec` с + Zero-Drop Session Resumption | **Всегда за CDN** (Яндекс CDN, cdnnow!, CDNvideo, TurboFlair, Cloudflare). Ставить `packetDownlinkMaxSec = 55` под 60s origin timeout РФ-CDN |
| `xhttp` / `stream-one` | Один двунаправленный HTTP/2 POST-поток | **Прямой VPS без CDN** (максимальная скорость, минимальный оверхед) |
| `ws` | WebSocket upgrade | Резерв для прокси без HTTP/2 |

**Критические требования к Nginx / CDN перед `vsm-edge`:**
- В Nginx обязательно: `proxy_buffering off; proxy_request_buffering off; proxy_http_version 1.1; proxy_read_timeout 120s;` + проброс `Upgrade`/`Connection` для WS.
- В панели CDN отключить кэширование для пути туннеля (`wsPathPrefix`, например `/live/chat/*` или `/live/hls/stream/*`).

---

## 4. Форматы конфигов и ссылок

### 4.1. `configs/server.json` (основные поля)
```json
{
  "listenAddr": "0.0.0.0:8443",
  "publicDomain": "vpn.example.com:443",
  "relayUpstream": "http://127.0.0.1:3000",
  "wsPathPrefix": "/live/chat/{channel}",
  "tlsCertFile": "",
  "tlsKeyFile": "",
  "allowPrivate": false,
  "rateLimitPerMin": 30,
  "adblockEnabled": false,
  "adblockListFile": "",
  "maxUniqueIPs": 0,
  "maxDevices": 0,
  "outboundRules": [
    { "domains": ["netflix.com", "*.openai.com"], "proxy": "socks5://127.0.0.1:40000" }
  ],
  "transport": {
    "maxStreamsPerSession": 512,
    "yamuxKeepAliveSec": 47,
    "yamuxWindowMb": 16,
    "handshakeTimeoutSec": 15,
    "udpSessionTimeoutSec": 90,
    "packetDownlinkMaxSec": 55
  },
  "clientDefaults": {
    "transport": "xhttp",
    "xhttpMode": "packet-up",
    "browserProfile": "chrome133",
    "utlsFingerprint": "chrome",
    "shaperProfile": "balanced",
    "pqPublicKey": "",
    "echEnabled": false,
    "h3Decoy": false,
    "hostHeader": "",
    "mtuHint": 1380,
    "backgroundChaff": false,
    "camouflagePresetFile": "",
    "fallbackBaseUrls": [],
    "packetDownlinkMaxSec": 55,
    "poolSize": 4,
    "rotationMinutes": 45,
    "dohServer": "https://1.1.1.1/dns-query"
  },
  "panel": {
    "listenAddr": "0.0.0.0:2053",
    "metricsToken": "",
    "clusterRole": "standalone",
    "clusterSecret": "",
    "clusterPeers": [],
    "backupIntervalHours": 0,
    "totpEnabled": false
  }
}
```

### 4.2. Формат ссылки `vsm://`
```
vsm://<psk_hex>@<publicDomain>?pub=<serverPubHex>&tr=xhttp&xm=packet-up&pq=<mlkemPubB64>&browserProfile=chrome133&shaper=balanced&ech=1&h3=1&chaff=1&host=<frontHost>&mtu=1380&fb=<cdn1,cdn2>&pdmax=55#client_name
```
- Все V5-параметры (`pq`, `browserProfile`, `shaper`, `ech`, `h3`, `chaff`, `host`, `mtu`, `fb`, `pdmax`) опциональны: v2–v4 клиенты их игнорируют и остаются обратно совместимыми.

---

## 5. REST API панели (`http://127.0.0.1:2053`)

Все `/api/*` (кроме `/api/login` и `/sub/<token>`) требуют cookie-сессию панели. `/metrics` принимает cookie панели или `Authorization: Bearer <metricsToken>`.

- **Auth & 2FA:**
  - `POST /api/login` `{username, password, totp?}`, `POST /api/logout`, `GET /api/me`, `POST /api/credentials`
  - `POST /api/totp/setup` `{disable?: bool}` — создаёт временный `pendingTOTPSecret` (2FA НЕ включается до подтверждения!)
  - `POST /api/totp/verify` `{code}` — проверяет код и **только при успехе** сохраняет `totpEnabled=true`
- **Мониторинг и сессии:**
  - `GET /api/stats`, `GET /api/sessions`, `DELETE /api/sessions/<id>`, `GET /api/logs`, `GET /api/audit`, `GET /metrics`
- **Клиенты:**
  - `GET/POST /api/users`, `PUT/DELETE /api/users/<name>`, `POST /api/users/bulk`
  - `GET /api/users/<name>/config` (QR, `vsm://`, `/sub/`, `client.json`)
  - `POST /api/users/<name>/reset`, `POST /api/users/reset-all`, `GET /api/users/export-uris`
  - `GET /api/users/<name>/devices`, `POST /api/users/<name>/devices/reset` (HWID)
- **Настройки (все применяются Hot-Reload без разрыва сессий):**
  - `GET/PUT /api/camouflage`, `POST /api/camouflage/probe`
  - `GET/PUT /api/transport` (`transport` + `clientDefaults`, включая `h3Decoy`, `camouflagePresetFile`, `browserProfile`, `echEnabled`, `backgroundChaff`)
  - `GET/PUT /api/settings` (домен, ACL, SSRF, AdBlock, `maxUniqueIPs`, `maxDevices`, `outboundRules`, TLS-пути, `metricsToken`, кластер, вебхуки, расписание бэкапов)
  - `POST /api/pq/generate`, `GET /api/tls/info`, `POST /api/tls/generate`, `POST /api/reload`
  - `GET/POST /api/backup`, `POST /api/backup/now`

---

## 6. Частые проблемы и как их решать

1. **Через CDN рвутся длинные соединения каждые 60 секунд:**
   Переключите транспорт на `xhttp / packet-up` и поставьте `packetDownlinkMaxSec = 55`.
2. **В панели изменили `web/` (`index.html`/`app.js`), но в браузере всё по-старому:**
   Фронтенд встроен в бинарник через `go:embed` — нужно пересобрать `vsm-edge` (`go build ./cmd/vsm-edge`), перезапустить его и нажать `Ctrl+F5`.
3. **Active-probing / сканер на домене:**
   Проверьте `relayUpstream` — он должен указывать на живой сайт, а `wsPathPrefix` не должен конфликтовать с обычными страницами сайта.
4. **Не проходит UDP (звонки, игры, QUIC):**
   Убедитесь, что `udpSessionTimeoutSec >= 90`, а на клиенте включён UDP-over-VSM.
5. **Как обновить Let's Encrypt без разрыва клиентов:**
   Отправьте `SIGHUP` процессу `vsm-edge` (`kill -HUP $(pidof vsm-edge)`) или вызовите `POST /api/reload`.
6. **Клиент не подключается после включения ECH / HTTP/3:**
   Обе опции имеют встроенный авто-фоллбэк (ECH кэширует отказ на 10 мин, H3 откатывается на H2). Если проблема остаётся — проверьте `vsm-client probe -url https://<domain>`.
