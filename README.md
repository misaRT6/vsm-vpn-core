# VSM v5 — Video Segment Masking

![Go](https://img.shields.io/badge/Go-1.24+-00ADD8?style=flat-square&logo=go&logoColor=white)
![Version](https://img.shields.io/badge/Release-v5.0.0-10b981?style=flat-square)
![Crypto](https://img.shields.io/badge/Crypto-X25519%20%2B%20ML--KEM--768%20%2B%20ChaCha20--Poly1305-3b82f6?style=flat-square)
![Transport](https://img.shields.io/badge/Transport-XHTTP%20H2%20(packet--up%20%7C%20stream--one)%20%2B%20WSS-6366f1?style=flat-square)

**VSM (Video Segment Masking)** — экспериментальный VPN-протокол, сервер (`vsm-edge`), CLI-клиент (`vsm-client`) и Telegram-бот (`vsm-tgbot`) на Go. Идея выросла из переосмысления лёгкого транспорта вроде **VLESS + XHTTP**, но с упором на **маскировку под живой сайт с видео-сегментами (`.m3u8`/`.ts`) и устойчивую работу за российскими и зарубежными CDN** (Яндекс CDN / Gcore, TurboFlare, CDNvideo, cdnnow!, Cloudflare).

> [!WARNING]
> **Дисклеймер:** это чистый вайб-код. Автор ни за что не отвечает — используйте исключительно на свой страх и риск («AS IS»). Были проведены серьёзные тестирования.

> [!TIP]
> - **Подробные гайды по настройке каждой функции:** [docs/README.md](docs/README.md) ([Установка и TLS](docs/01-install-and-deploy.md) · [CDN и Anti-DPI](docs/02-cdn-and-antidpi.md) · [Маскировка и пресеты](docs/03-camouflage-and-presets.md) · [Клиенты, ACL, 2FA, WARP](docs/04-clients-routing-security.md) · [Кластер, Prometheus, бэкапы, TG-бот](docs/05-cluster-monitoring-tgbot.md))
> - **Один файл для любой ИИ (ChatGPT / Claude / Gemini / DeepSeek):** [`LLM_CONTEXT.md`](LLM_CONTEXT.md) — просто прикрепите его в чат, и нейросеть сразу будет знать всю архитектуру, конфиги, API и решения проблем VSM v5.

---

## Как это работает (простыми словами)

Обычные VPN сразу после TLS-рукопожатия гонят прокси-трафик, и DPI/ТСПУ быстро отличают их от обычного браузера. **VSM притворяется обычным зрителем, который открыл сайт и смотрит видео:**

1. **Сайт-приманка на вашем домене:** в панели указывается любой сайт (свой стриминг/блог или внешний). Если на домен зайдёт браузер или бот-сканер провайдера — откроется живой сайт без единого признака VPN.
2. **Естественный заход с браузерным отпечатком:** клиент открывает сайт по HTTP/2 с согласованным отпечатком **Chrome 133 / Firefox 135 / Safari 18** (`uTLS` + Akamai HTTP/2 SETTINGS + `CookieJar` + TLS 1.3 Session Resumption), грузит ассеты и переходит по страницам с человеческими паузами (встроенный профиль или свой **Марковский JSON-пресет**).
3. **Маскировка под видео-сегменты:** в видео-режиме клиент подгружает плейлисты `.m3u8` / превью / `.ts`-чанки (**EcoCache**), а сам туннель садится поверх того же HTTP/2-соединения на путь видео-сегмента (`/live/hls/stream/{channel}/...`).
4. **Три транспорта на выбор:**
   - **`xhttp / packet-up` (рекомендуется для CDN):** серия независимых `POST` (uplink, flush 10 мс) + ротируемый `GET` (downlink 45–55 с под 60s origin timeout российских CDN) с **Zero-Drop Session Resumption** — обрыв CDN не рвёт TCP-соединения внутри туннеля.
   - **`xhttp / stream-one`:** один двунаправленный HTTP/2-поток (максимальная скорость при прямом подключении к VPS).
   - **`ws` (WebSocket):** резервный транспорт, если перед сервером стоит прокси без HTTP/2.

```mermaid
flowchart LR
    A["VSM-клиент (Chrome133 / FF135 / Safari18)"] --> B["Визит на сайт-приманку (HTTP/2 + CookieJar)<br/>главная → ассеты → страницы с паузами"]
    B --> C["Видео-сегменты (.m3u8 / .ts) + 0-RTT Resumption"]
    C --> D["VPN-туннель XHTTP (packet-up / stream-one) или WSS<br/>X25519 + ML-KEM-768 + ChaCha20-Poly1305 + Re-Keying"]
    D --> E["Интернет (TCP + UDP Full-Cone NAT)"]
    D -. "Браузер или Active Probe DPI" .-> F["Побайтовый ответ сайта-приманки"]
```

---

## Возможности VSM v5

### Криптография и транспорт
- **Постквантовый гибрид `X25519 + ML-KEM-768`** (stdlib `crypto/mlkem`) + `ChaCha20-Poly1305` AEAD. Сервер принимает v2 (классический X25519) и v3/v5 (PQ) клиентов одновременно **без единого открытого magic-байта версии**.
- **In-Session Forward Secrecy Ratchet (Re-Keying):** автоматическая смена AEAD-ключей C2S/S2C внутри живой сессии без разрыва потоков.
- **O(1) аутентификация на 200 000+ пользователей:** 1 ECDH + XOR-маска `userID` + хэш-таблица (constant-time защита от timing-оракулов) + 32-шардовый `NonceCache` на 262 144 записей.
- **UDP Full-Cone NAT + Fast-Path:** один внешний UDP-сокет на поток (звонки, игры, HTTP/3), SSRF-проверка каждой датаграммы и drop-tail очередь >150 мс.

### Стелс и обход DPI / ТСПУ
- **Multi-Browser Rotation:** профили `chrome133`, `firefox135`, `safari18` и `random` (фиксируется на всю сессию).
- **TLS 1.3 Session Resumption (0-RTT tickets)** + **ECH (Encrypted ClientHello)** поверх uTLS DoH (RR type 65) с автоматическим фоллбэком.
- **Multi-CDN Failover:** автоматическое переключение между резервными CDN с обязательным стелс-визитом `EmulateVisit()` на новом CDN перед открытием туннеля.
- **Domain Fronting** (`hostHeader` отдельно от TLS SNI), **SNI-фрагментация** (строго ≤ 2 сегментов), **HTTP/3 (QUIC) Decoy** с 10-минутным кэшем фоллбэка на H2.
- **Adaptive ML-DPI Shaper (`off` / `balanced` / `stealth`) + Adaptive MTU (1200–1500):** нелинейный паддинг (не кратный 16), коалесинг uplink, burst-shaping с low-latency bypass для DNS/игр/звонков и опциональный **Background Chaff**.
- **Марковские JSON-пресеты (`camouflagePresetFile`):** загрузка собственной карты страниц, весов переходов и человеческих пауз.
- **Анти-пробинг:** невалидные/битые/повторные запросы на туннельные пути после `antiProbeJitterDelay()` уходят в сайт-приманку с побайтово идентичным ответом.

### Сервер, кластер, безопасность и панель оператора (`VSM Control`)
- **Pure-Go WAL-хранилище пользователей:** CRUD-операции на 200k юзеров за микросекунды с периодическим компактированием в `server.json`.
- **Zero-Downtime Hot-Reload & Connection Draining:** динамический TLS (`GetCertificate`), перезагрузка по `SIGHUP` и `/api/reload` без обрыва живых сессий, мягкий drain при остановке.
- **Кластер `Master → Edge`:** синхронизация юзеров, квот и банов по HMAC-SHA256 с защитой от replay.
- **Анти-слив подписок:** лимит уникальных `/24` IP (`maxUniqueIPs`) и **HWID Device-Binding** (`maxDevices` + сброс устройств в панели).
- **Безопасность панели:** `scrypt`-хэши, **2FA TOTP (Google Authenticator)**, **Audit Log**, **Webhook-алерты** (Telegram / Discord / HTTP), **AES-256-GCM авто-бэкапы**.
- **Сетевые функции Edge:** встроенный **Edge AdBlock / Anti-Tracker** (O(1) до `net.Dial`), **Domain Outbound Routing** (отправка выбранных доменов через локальный SOCKS5/WARP), строгая **SSRF-защита** (loopback, RFC1918, link-local, CGNAT), **Prometheus `/metrics`**.
- **Telegram-бот управления (`vsm-tgbot`)** и готовый **Prod Deploy Pack (`deploy/`)**.

---

## Быстрый старт

### 1. Сборка из исходников (Go 1.24+)

**Linux / macOS:**
```bash
git clone https://github.com/misaRT6/vsm-vpn-core.git
cd vsm-vpn-core
go build -o bin/vsm-edge   ./cmd/vsm-edge
go build -o bin/vsm-client ./cmd/vsm-client
go build -o bin/vsm-tgbot  ./cmd/vsm-tgbot
```

**Windows (PowerShell):**
```powershell
git clone https://github.com/misaRT6/vsm-vpn-core.git
cd vsm-vpn-core
go build -o bin\vsm-edge.exe   .\cmd\vsm-edge
go build -o bin\vsm-client.exe .\cmd\vsm-client
go build -o bin\vsm-tgbot.exe  .\cmd\vsm-tgbot
```

### 2. Генерация конфига и запуск сервера (VPS)

```bash
# 1) Сгенерировать X25519 + PQ ML-KEM-768 ключи, configs/server.json и configs/client.json:
./bin/vsm-edge keygen \
  -out-dir ./configs \
  -domain https://your-domain.com \
  -decoy https://example.org \
  -panel-addr 127.0.0.1:2053 \
  -panel-pass StrongPass123 \
  -xhttp-mode packet-up \
  -fallback-cdns "https://cdn1.example.ru,https://cdn2.example.com" \
  -packet-downlink-max-sec 55

# 2) Запустить сервер + встроенную веб-панель:
./bin/vsm-edge -config ./configs/server.json
```

Веб-панель по умолчанию слушает `http://127.0.0.1:2053`. Открывайте её с VPS безопасно через SSH-туннель:
```bash
ssh -L 2053:127.0.0.1:2053 root@your-vps
```

Для быстрого продакшн-деплоя на Ubuntu/Debian (с тюнингом `sysctl` BBR, `ulimit -n 524288`, Let's Encrypt `SIGHUP`-хуком и дашбордом Grafana) используйте скрипты из папки `deploy/`:
- `deploy/deploy.sh`
- `deploy/docker-compose.prod.yml`
- `deploy/grafana-vsm-dashboard.json`

### 3. Запуск CLI-клиента и диагностика CDN

Скачайте `client.json` из панели (**«QR / Конфиг» → «Скачать client.json»**) или возьмите `configs/client.json`:

```bash
# Запуск локального прокси (SOCKS5 TCP+UDP: 127.0.0.1:10808, HTTP: 127.0.0.1:10809):
./bin/vsm-client -config client.json

# Проверка живых CDN на RTT, HTTP/2, Alt-Svc H3 и утечки кэширования:
./bin/vsm-client probe -config client.json
# или по списку URL:
./bin/vsm-client probe -urls "https://cdn1.example.ru,https://cdn2.example.com" -count 3
```

### 4. Графические клиенты
- **Android:** [misaRT6/sphere-vpn-android](https://github.com/misaRT6/sphere-vpn-android) — поддержка `vsm://` (PQ ML-KEM-768, `packet-up`, Multi-CDN, ECH, 0-RTT, HWID, тест CDN, LAN sharing, диагностика).

---

## Структура репозитория

```text
├── cmd/
│   ├── vsm-edge/        # Edge-сервер, keygen, hot-reload и встроенная веб-панель VSM Control
│   ├── vsm-client/      # CLI-клиент (SOCKS5 10808 + HTTP 10809) + `probe` (диагностика CDN)
│   └── vsm-tgbot/       # Telegram-бот управления панелью (/stats, /users, /add, /del, /sub, /reload)
├── pkg/
│   ├── proto/           # X25519 + ML-KEM-768 (PQ), ChaCha20-Poly1305, Re-Keying Ratchet, O(1) Registry, NonceCache, Shaper/MTU
│   ├── camouflage/      # Chrome133/FF135/Safari18 (uTLS+H2), 0-RTT Resumption, ECH/DoH, HTTP/3 Decoy, Markov Preset Engine, Chaff, CDN Probe
│   ├── vsm/             # EdgeServer (packet-up / stream-one / WSS), UDP Full-Cone NAT, AdBlock, Outbound SOCKS5, IP/HWID limits, Draining
│   └── panel/           # Веб-панель VSM Control, WALStore, Dynamic TLS, Cluster Sync, 2FA TOTP, Audit Log, Webhooks, AES-GCM Backups, /metrics
├── deploy/              # docker-compose.prod.yml, deploy.sh (BBR + SIGHUP TLS), grafana-vsm-dashboard.json
├── Dockerfile
└── entrypoint.sh
```
