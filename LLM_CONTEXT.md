# VSM v5 (Video Segment Masking) — Полный инженерный контекст для ИИ

> **Зачем нужен этот файл:** прикрепите `LLM_CONTEXT.md` в чат любой нейросети (ChatGPT, Claude, Gemini, DeepSeek, Qwen и т.д.) — после прочтения ИИ сразу понимает всю архитектуру, криптографию, транспорты, анти-DPI механизмы, карту каждого файла, форматы конфигов, REST API панели, деплой и критические подводные камни проекта **VSM v5**.
>
> **Репозиторий:** `https://github.com/misaRT6/vsm-vpn-core`
> **Язык / тулчейн:** Go **1.24+** (обязателен — используется стандартный `crypto/mlkem` для постквантового ML-KEM-768).
> **Дисклеймер:** экспериментальный проект, прошедший серию жёстких краш-, нагрузочных и adversarial/red-team проверок (криптография, битовые мутации, тайминг-оракул, active-probing, 200k WAL-масштаб, ML-DPI классификация, реальный 0-RTT resumption).

---

## 1. Философия и главная идея VSM v5

Классические VPN-протоколы легко выявляются современными системами DPI/ТСПУ по трём причинам:
1. Нестандартный TLS/HTTP2 отпечаток (Go `crypto/tls` отличается от реального браузера по JA3/JA4, GREASE и HTTP/2 `SETTINGS`).
2. Прокси-трафик начинается сразу после TLS-рукопожатия — без естественного «захода» на сайт, загрузки HTML/CSS/JS и cookies.
3. Обычные длинные потоки ломаются буферизирующими CDN (60-секундный origin timeout, буферизация POST-тел).

**Как это решает VSM v5:**
- На домене VPN работает **живой сайт-приманка (`relayUpstream`)**. Любой браузер или сканер провайдера (active-probing) получает **байт-в-байт** ответ этого сайта — ни одного заголовка `X-VPN`, ни одного статичного magic-байта.
- Клиент VSM притворяется **реальным браузером** (`Chrome 133`, `Firefox 135` или `Safari 18` — согласованно по `uTLS` + Akamai HTTP/2 `SETTINGS` + `CookieJar` + `User-Agent` + `Sec-CH-UA` + порядок заголовков + реальный TLS 1.3 Session Resumption).
- Перед поднятием туннеля клиент совершает **натуральный визит на сайт** (встроенный профиль `streaming`/`auto`/`custom` или внешний **Марковский JSON-пресет** с весами входов, переходами и человеческими паузами), после чего открывает зашифрованный туннель поверх того же HTTP/2-соединения на пути видео-сегмента или чата.
- Поверх туннеля работает мультиплексирование **Yamux** (TCP + **UDP Full-Cone NAT**), **Post-Quantum гибридный handshake (`X25519 + ML-KEM-768`)**, **In-Session Re-Keying**, **Adaptive ML-DPI Shaper** и **Zero-Drop Session Resumption** для работы за российскими и зарубежными CDN.

---

## 2. Полная карта файлов репозитория

### Точки входа (`cmd/`)
- `cmd/vsm-edge/main.go` — основной бинарник сервера (`vsm-edge`): читает `server.json`, поднимает `EdgeServer`, веб-панель (`pkg/panel`), `DynamicCertManager`, обработчик `SIGHUP` (Hot-Reload) и `SIGTERM`/`SIGINT` (Graceful Draining).
- `cmd/vsm-client/main.go` — CLI-клиент (`vsm-client`): локальный SOCKS5-прокси поверх VSM v5 (поддержка `client.json`, Multi-CDN, UDP-over-VSM).
- `cmd/vsm-client/probe.go` — подкоманда `vsm-client probe -url https://...`: диагностика DNS/DoH, TLS/SNI, HTTP/2, ECH, задержки и доступности CDN/домена.
- `cmd/vsm-tgbot/main.go` — Telegram-бот (`vsm-tgbot`) для управления панелью (выдача ключей/QR, статус, kick сессий).

### Криптография, фрейминг и шейпинг (`pkg/proto/`)
- `pkg/proto/crypto.go` — базовый handshake **X25519 + PSK + HKDF-SHA256 + ChaCha20-Poly1305**, вычисление `userTag` (constant-time проход по пользователям, защита от timing-oracle), `NonceCache` с потолком 65 536 (защита от replay-атак), `UserConfig`. В хендшейке **нет статичных magic-байт** — каждый пакет выглядит как случайные высокоэнтропийные байты разной длины.
- `pkg/proto/pq.go` — постквантовый гибрид **X25519 + ML-KEM-768** (Go 1.24 stdlib `crypto/mlkem`). Полная обратная совместимость: если клиент не передаёт PQ-ключ, сервер принимает классический X25519; если передаёт — общий секрет смешивается из обоих (`X25519 || ML-KEM-768`).
- `pkg/proto/rekey.go` — **In-Session Re-Keying Ratchet**: периодическая ротация AEAD-ключей прямо внутри живой сессии (Forward Secrecy без разрыва туннеля).
- `pkg/proto/stream.go` — зашифрованный потоковый слой поверх транспорта (AEAD-фреймы с переменным padding и защитой от bit-flip).
- `pkg/proto/shaper.go` — **Adaptive ML-DPI Shaper** (`off` / `balanced` / `stealth`) + `computePadLenShared` + MTU-хинт. Сглаживает всплески даунлинка и коалесит аплинк под MTU 4G/5G (`1380 B`).
- `pkg/proto/xhttp_stream.go` — транспорт `xhttp / stream-one` (один двунаправленный HTTP/2-поток).
- `pkg/proto/xhttp_packet.go` — транспорт `xhttp / packet-up` (серия независимых POST + ротируемый GET для буферизирующих CDN).

### Браузерный движок и маскировка (`pkg/camouflage/`)
- `pkg/camouflage/browser.go` — `BrowserEngine`: uTLS + `fhttp2Adapter` + `utlsRoundTripper` + `CookieJar`, TLS SNI Fragmentation, EcoCache, корректный `Close()` (закрывает все idle-соединения без утечки горутин и FD).
- `pkg/camouflage/profiles.go` — согласованные профили браузеров `chrome133`, `firefox135`, `safari18`, `random` (uTLS HelloID + Akamai HTTP/2 `SETTINGS` + `User-Agent` + `Sec-CH-UA` + `Sec-Fetch-*` + порядок заголовков). Профиль фиксируется на всю сессию, чтобы отпечаток не «скакал».
- `pkg/camouflage/resumption.go` — реальный **TLS 1.3 0-RTT Session Resumption** с `uTLS` `ClientSessionCache`.
- `pkg/camouflage/ech.go` — **ECH (Encrypted ClientHello)** поверх DoH (`DNS HTTPS RR`) с мгновенным фоллбэком на обычный ClientHello и кэшированием отказа на 10 минут.
- `pkg/camouflage/h3.go` — **HTTP/3 (QUIC) Decoy** (`h3Manager`) с автоматическим мягким фоллбэком на HTTP/2 и корректным `CloseIdleConnections()`.
- `pkg/camouflage/chaff.go` — **Background Chaff**: 1–2 лёгких GET на сайт-приманку при простое дольше случайных 45–120 с, чтобы idle-туннель не выглядел мёртвым.
- `pkg/camouflage/preset.go` & `pkg/camouflage/preset_engine.go` — движок **Марковских JSON-пресетов** (`entry_weights → pages → transitions`, `human_pauses_ms`, `header_sets` с подстановками `{origin}`, `{referer_path}`, `{login}` и мягким фоллбэком при битом файле).
- `pkg/camouflage/probe.go` — `ProbeDecoySite`: сканер сайта-приманки из панели (собирает реальные страницы и CSS/JS/img ассеты).
- `pkg/camouflage/cdnprobe.go` — бенчмарк и проверка CDN-узлов для Multi-CDN выбора.

### Ядро сервера и клиента (`pkg/vsm/`)
- `pkg/vsm/server.go` — `EdgeServer`, конфиги `ServerConfig`, `ClientProfileDefaults`, `TransportTuning`, `PanelSettings`, reverse-proxy на `relayUpstream` (байт-в-байт decoy), Anti-Probe jitter, 4KB pre-auth limit, rate-limiter, SSRF & Outbound ACL.
- `pkg/vsm/server_packet.go` — серверная сторона `xhttp / packet-up` + **Zero-Drop Session Resumption** (переоткрытие downlink GET без разрыва Yamux-потоков).
- `pkg/vsm/client.go` — `Client`, `ClientConfig`, пул соединений (`PoolSize`), плановая ротация (`RotationMinutes`), Multi-CDN failover (каждый failover с натуральным decoy-визитом на новый домен!), `Client.Close()` (полная очистка `BrowserEngine`).
- `pkg/vsm/client_packet.go` — клиентская сторона `xhttp / packet-up` (uplink flush `10 ms` для низкого RTT ~10 мс вместо 120 мс; ротация downlink GET 45–`packetDownlinkMaxSec` с).
- `pkg/vsm/session.go` — управление активными Yamux-сессиями, подсчёт трафика, `KickSession`.
- `pkg/vsm/udp.go` — **UDP Full-Cone NAT + fast-path** (UDP-over-VSM для звонков, игр, QUIC/HTTP3).
- `pkg/vsm/adblock.go` — **Edge AdBlock / Anti-Tracker**: `O(1)` блокировка рекламных и трекинговых доменов на сервере **до `net.Dial`** (встроенный список + внешний файл `hosts`/AdBlock-формата, hot-reload).
- `pkg/vsm/outbound.go` — **Outbound Rules**: маршрутизация заданных доменов (`*.openai.com`, `netflix.com`) через SOCKS5-прокси (например локальный Cloudflare WARP) с сохранением полной SSRF-защиты до прокси.
- `pkg/vsm/iplimit.go` — анти-слив по подсетям: учёт уникальных `/24` (IPv4) и `/64` (IPv6) за скользящие 10 минут.
- `pkg/vsm/devices.go` — анти-слив по устройствам: привязка HWID (`X-VSM-HWID`) к подписке `/sub/<token>` с лимитом `maxDevices` и сбросом из панели.
- `pkg/vsm/drain.go` — **Graceful Draining**: отказ новым подключениям и плавное завершение активных сессий при остановке сервера.
- `pkg/vsm/users_dynamic.go` — потокобезопасное `O(1)` обновление карты пользователей в памяти без блокировки датаплейна.

### Веб-панель, WAL, кластер и мониторинг (`pkg/panel/`)
- `pkg/panel/panel.go` — HTTP-контроллер панели, все основные `/api/*` эндпоинты, генерация `vsm://` URI / QR / `client.json` / `/sub/<token>`, `embed.FS` фронтенда (`pkg/panel/web/`).
- `pkg/panel/v5_api.go` — V5 эндпоинты: 2FA TOTP (`/api/totp/setup`, `/api/totp/verify`), Audit Log (`/api/audit`), устройства (`/api/users/<name>/devices`), ручной зашифрованный бэкап (`/api/backup/now`), кластерная синхронизация (`/api/cluster/sync`).
- `pkg/panel/auth.go` — bcrypt-хэши паролей, HMAC-cookie сессии, `requireAuth`.
- `pkg/panel/totp.go` — RFC 6238 TOTP (SHA1, 6 цифр, шаг 30 с, окно ±1 слот) + генерация `otpauth://`.
- `pkg/panel/store.go` — **WALStore** (pure-Go append-only JSONL): 200 000 пользователей загружаются за ~390 мс, одна мутация — ~2.3 мкс.
- `pkg/panel/metrics.go` — экспортёр **Prometheus `/metrics`** (cookie панели или `Authorization: Bearer <metricsToken>` в constant-time).
- `pkg/panel/cluster.go` — **Multi-Node кластер** (`standalone` / `master` / `edge`): master пушит дельты пользователей (создание/обновление/удаление) на edge-узлы с подписью HMAC-SHA256 и anti-replay nonce/timestamp.
- `pkg/panel/alerts.go` — **Webhook-алерты** (Telegram / Discord / generic) с дедупликацией 5 минут.
- `pkg/panel/audit.go` — кольцевой журнал аудита действий администратора.
- `pkg/panel/backup.go` — планировщик зашифрованных бэкапов (`scrypt + AES-256-GCM`) в `configs/backups/` с ротацией 14 последних.
- `pkg/panel/dyn_tls.go`, `pkg/panel/tlsgen.go`, `pkg/panel/sighup_unix.go`, `pkg/panel/sighup_windows.go` — горячая перезагрузка TLS-сертификатов без разрыва сессий (`SIGHUP` + `/api/reload`) и генератор самоподписанных ECDSA P-256 сертификатов.
- `pkg/panel/web/` — `index.html`, `app.js`, `styles.css` (единый терминальный UI, без внешних CDN-скриптов, делегирование событий через `data-act`).

### Инфраструктура и документация
- `deploy/deploy.sh`, `deploy/docker-compose.prod.yml`, `deploy/grafana-vsm-dashboard.json`
- `docs/README.md`, `docs/01-install-and-deploy.md` … `docs/05-cluster-monitoring-tgbot.md`

---

## 3. Криптография и защита трафика (детали реализации)

1. **Рукопожатие (Handshake):**
   - **Classic (v2–v5):** эфемерный X25519 + статический публичный ключ сервера + пользовательский 32-байтный PSK → `HKDF-SHA256` → ключи `ChaCha20-Poly1305` (раздельные для c2s/s2c).
   - **Post-Quantum Hybrid (v4–v5):** дополнительно инкапсуляция **ML-KEM-768** (`crypto/mlkem`); общий секрет комбинирует `X25519` и `ML-KEM-768`.
   - **Идентификация пользователя:** `userTag` вычисляется с эфемерной солью (нет статичного ID в открытом виде), сервер проверяет список пользователей в **constant-time** (по замерам разница timing-oracle ~0.7 мкс — ниже сетевого джиттера).
   - **Anti-Replay:** `NonceCache` (потолок 65 536 записей с вытеснением) + проверка timestamp. Повторный или модифицированный пакет (проверено на ~20 000 bit-flip мутаций: **0 принято**) молча режется, а клиенту отдаётся decoy или закрытие с Anti-Probe jitter.
   - **Pre-auth лимит:** до успешной аутентификации сервер читает не более **4 КБ** (защита от OOM/флуда).
2. **In-Session Re-Keying (`pkg/proto/rekey.go`):**
   - Внутри длинной сессии ключи AEAD периодически перегенерируются (Ratchet) без разрыва Yamux-потоков.
3. **Защита от Active-Probing:**
   - При неверном пути, неверном PSK, невалидном пакете или обычном HTTP-запросе сервер прозрачно проксирует запрос на `relayUpstream` — ответ **байт-в-байт** совпадает с сайтом-приманкой.
4. **Адаптивный ML-DPI Shaper (`pkg/proto/shaper.go`):**
   - Режимы `off`, `balanced`, `stealth`.
   - **Важный инвариант (`computePadLenShared`):** нельзя агрессивно раздувать маленькие uplink-фреймы (ACK/запросы), иначе средняя длина пакетов `c2s_len_mean` вырастает с ~45 Б до 127+ Б и начинает палиться ML-классификаторами! Паддинг должен быть пропорционально малым на коротких кадрах.

---

## 4. Транспорты, CDN и сетевые правила

| Параметр | `xhttp / packet-up` (CDN) | `xhttp / stream-one` (VPS) | `ws` (Резерв) |
|---|---|---|---|
| Uplink | Серия коротких HTTP/2 `POST` (idle flush **10 мс**) | Непрерывный HTTP/2 `POST` body | WebSocket frames |
| Downlink | Длинный HTTP/2 `GET`, ротация каждые `45..packetDownlinkMaxSec` с | HTTP/2 response stream | WebSocket frames |
| Буферизирующие CDN (Яндекс CDN / Gcore, cdnnow!, CDNvideo, TurboFlair, Cloudflare) | **Работает идеально** (Zero-Drop Resumption) | Часто ломается из-за буферизации POST | Зависит от поддержки WS на CDN |
| Рекомендуемый `packetDownlinkMaxSec` | **`55`** для РФ-CDN (origin timeout 60 с), до `90` для Cloudflare | не используется | не используется |

**Обязательные настройки прокси перед `vsm-edge` (Nginx):**
```nginx
proxy_http_version 1.1;
proxy_buffering off;
proxy_request_buffering off;
proxy_read_timeout 120s;
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection "upgrade";
```

**Multi-CDN Failover:**
- `fallbackBaseUrls` задаётся списком URL через запятую.
- При отказе основного CDN клиент переключается на следующий, **обязательно** выполняя полноценный decoy-визит на новом CDN перед открытием туннеля (чтобы на новом CDN-провайдере не было подозрительного «голого» входа сразу на поток без главной страницы).

---

## 5. Браузерный движок и тонкие технические грабли (НЕ СЛОМАТЬ!)

Эти баги уже были найдены и починены в бою — любая будущая доработка **обязана** сохранять эти инварианты:

1. **uTLS + TLS 1.3 Session Resumption (`pkg/camouflage/browser.go`, `resumption.go`):**
   - `uTLS` паникует на 2-м соединении при включённом `ClientSessionCache`, если в `ClientHelloSpec` не соблюдён порядок PSK-расширения.
   - **Обязательно держать:** `OmitEmptyPsk: true`, `PreferSkipResumptionOnNilExtension: true`, и расширение `PreSharedKeyExtension` **строго последним** в списке расширений `ClientHelloSpec`. Тогда реальное возобновление (`r.TLS.DidResume == true`) стабильно работает на всех 3 профилях (`chrome133`, `firefox135`, `safari18`).
2. **Утечка горутин и файловых дескрипторов при закрытии клиента (`pkg/vsm/client.go`, `pkg/camouflage/browser.go`):**
   - При `Client.Close()` обязательно вызывать `BrowserEngine.Close()`, который вызывает `CloseIdleConnections()` у `fhttp2Adapter`, `utlsRoundTripper` и `h3Manager`. Без этого при ротации сессий копятся висящие H2/H3 коннекты.
3. **Низкий RTT на `packet-up` (`pkg/vsm/client_packet.go`):**
   - Таймер idle-flush uplink буфера должен быть **10 мс** (раньше было 120 мс — это давало 120 мс пинга даже на loopback!).
4. **Windows WAL Truncate (`pkg/panel/store.go`):**
   - На Windows вызов `f.Truncate(0)` на файле, открытом с флагом `os.O_APPEND`, падает с `Access is denied`.
   - В `WALStore.TruncateWAL()` обязательно используется последовательность: `Close() → os.OpenFile(..., O_WRONLY|O_TRUNC) → Close() → reopen O_APPEND`.
5. **Двухфазная активация 2FA TOTP (`pkg/panel/v5_api.go`, `panel.go`):**
   - `POST /api/totp/setup` сохраняет новый секрет **только в памяти** (`p.pendingTOTPSecret`), НЕ включает `cfg.Panel.TOTPEnabled` и НЕ пишет его в `server.json`.
   - Только `POST /api/totp/verify` с **валидным** 6-значным кодом активирует `cfg.Panel.TOTPEnabled = true` и сохраняет секрет на диск. При неверном коде возвращается `401` и 2FA остаётся выключенной.
6. **Согласованность `PUT /api/transport` и `PUT /api/settings` (`pkg/panel/panel.go`, `web/app.js`):**
   - `PUT /api/transport` целиком перезаписывает `cfg.ClientDefaults` — фронтенд обязан отправлять ВСЕ поля (`browserProfile`, `utlsFingerprint`, `shaperProfile`, `pqPublicKey`, `echEnabled`, `h3Decoy`, `hostHeader`, `mtuHint`, `backgroundChaff`, `camouflagePresetFile`, `fallbackBaseUrls`, `packetDownlinkMaxSec`, `poolSize`, `rotationMinutes`, `dohServer`, `edgeIp`, `tlsFragment`, `ecoCache`).
   - `PUT /api/settings` обновляет `metricsToken`, `adblockEnabled`, `adblockListFile`, `maxUniqueIPs`, `maxDevices`, `outboundRules`, `clusterRole`, `clusterPeers`, `alertWebhooks`, `backupIntervalHours` и write-only секреты (`clusterSecret`, `backupPassphrase` — пустая строка НЕ затирает сохранённый секрет!).
7. **Встроенный UI (`//go:embed`):**
   - `pkg/panel/web/*` вшивается в бинарник `vsm-edge` на этапе компиляции. После правок HTML/JS/CSS нужно пересобрать `vsm-edge` и перезапустить процесс.

---

## 6. Справочник конфигов и URI

### `configs/server.json`
```json
{
  "listenAddr": "0.0.0.0:8443",
  "publicDomain": "vpn.example.com:443",
  "relayUpstream": "http://127.0.0.1:3000",
  "wsPathPrefix": "/live/chat/{channel}",
  "tlsCertFile": "",
  "tlsKeyFile": "",
  "allowPrivate": false,
  "blockedDomains": [],
  "blockedCidrs": [],
  "blockedPorts": [25, 465, 445, 6881],
  "rateLimitPerMin": 30,
  "adblockEnabled": true,
  "adblockListFile": "",
  "maxUniqueIPs": 0,
  "maxDevices": 0,
  "outboundRules": [
    { "domains": ["*.openai.com", "netflix.com"], "proxy": "socks5://127.0.0.1:40000" }
  ],
  "transport": {
    "maxStreamsPerSession": 512,
    "maxGlobalSessions": 0,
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
    "backgroundChaff": true,
    "camouflagePresetFile": "",
    "fallbackBaseUrls": [],
    "packetDownlinkMaxSec": 55,
    "poolSize": 4,
    "rotationMinutes": 45,
    "dohServer": "https://1.1.1.1/dns-query",
    "edgeIp": "",
    "tlsFragment": { "enabled": true, "lengthMin": 120, "lengthMax": 220, "intervalMinMs": 1, "intervalMaxMs": 3 },
    "ecoCache": { "enabled": true, "minIntervalSec": 35, "maxIntervalSec": 95, "maxRatioPct": 3.0 }
  },
  "panel": {
    "listenAddr": "0.0.0.0:2053",
    "basePath": "",
    "metricsToken": "",
    "clusterRole": "standalone",
    "clusterSecret": "",
    "clusterPeers": [],
    "alertWebhooks": [],
    "backupIntervalHours": 0,
    "backupPassphrase": "",
    "totpEnabled": false
  }
}
```

### Ссылка `vsm://` (обратно совместима с v2–v5)
```text
vsm://<psk_hex>@<publicDomain>?pub=<serverPubHex>&tr=xhttp&xm=packet-up&pq=<mlkemPubB64>&browserProfile=chrome133&fp=chrome&shaper=balanced&ech=1&h3=1&chaff=1&host=<frontHost>&mtu=1380&fb=<cdn1,cdn2>&pdmax=55#client_name
```
- `pub` — X25519 публичный ключ сервера (hex)
- `pq` — ML-KEM-768 публичный ключ (base64url, опционально)
- `tr` — `xhttp` или `ws`; `xm` — `packet-up` или `stream-one`
- `browserProfile` — `chrome133` | `firefox135` | `safari18` | `random` (`fp` — legacy uTLS)
- `shaper` — `off` | `balanced` | `stealth`
- `ech=1`, `h3=1`, `chaff=1`, `host=<domain>`, `mtu=1380`, `fb=<urls>`, `pdmax=55`

---

## 7. Полный список REST API панели

Авторизация: cookie-сессия (после `POST /api/login`). Для `/metrics` — cookie ИЛИ `Authorization: Bearer <metricsToken>`. Подписка `/sub/<token>` — публичная по токену (опционально с заголовком `X-VSM-HWID`).

| Метод и путь | Назначение |
|---|---|
| `POST /api/login` / `POST /api/logout` / `GET /api/me` | Вход (с `totp` при включённой 2FA), выход, текущий админ |
| `POST /api/credentials` | Смена логина/пароля администратора |
| `POST /api/totp/setup` / `POST /api/totp/verify` | Двухфазная настройка/отключение 2FA (TOTP) |
| `GET /api/stats` | Телеметрия сервера (CPU/RAM, сессии, потоки, PQ/Classic, Re-Key, UDP NAT, probes, SSRF, история трафика) |
| `GET /api/sessions` / `DELETE /api/sessions/<id>` | Список активных сессий и принудительный kick |
| `GET /api/users` / `POST /api/users` / `PUT /api/users/<name>` / `DELETE /api/users/<name>` | CRUD клиентов (O(1) через WAL) |
| `POST /api/users/bulk` | Массовое создание до 100 клиентов |
| `GET /api/users/<name>/config` | Выдача QR (data URL), `vsm://`, `/sub/<token>`, `client.json` |
| `POST /api/users/<name>/reset` / `POST /api/users/reset-all` / `GET /api/users/export-uris` | Сброс трафика, массовый экспорт URI |
| `GET /api/users/<name>/devices` / `POST /api/users/<name>/devices/reset` | Просмотр и сброс привязанных HWID |
| `GET /api/camouflage` / `PUT /api/camouflage` / `POST /api/camouflage/probe` | Настройка сайта-приманки, режима и сканер страниц/ассетов |
| `GET /api/transport` / `PUT /api/transport` | Транспорт, Multi-CDN, V5 стелс-слой, Shaper, TLS-frag, EcoCache, Yamux |
| `GET /api/settings` / `PUT /api/settings` | Домен, SSRF/ACL, AdBlock, анти-слив, Outbound Rules, TLS-пути, `metricsToken`, кластер, вебхуки, бэкапы |
| `POST /api/pq/generate` | Генерация/ротация ML-KEM-768 PQ-ключей (Hot-Reload) |
| `GET /api/tls/info` / `POST /api/tls/generate` / `POST /api/reload` | Статус TLS, генерация ECDSA сертификата, Hot-Reload конфига и TLS без разрыва сессий |
| `GET /api/logs` / `GET /api/audit` | Живые логи (`INFO`/`WARN`/`SEC`/`DECOY`) и Audit Log |
| `GET /api/backup` / `POST /api/backup` / `POST /api/backup/now` | Скачать/восстановить `server.json`, создать AES-256-GCM бэкап сейчас |
| `POST /api/cluster/sync` | Внутренний HMAC-эндпоинт приёма дельт пользователей на Edge-узле |
| `GET /metrics` | Метрики в формате Prometheus |

---

## 8. Команды сборки, проверки и деплоя

```bash
# Проверка кода и сборка всех бинарников (Go 1.24+)
go vet ./...
go build -ldflags="-s -w" -o bin/vsm-edge   ./cmd/vsm-edge
go build -ldflags="-s -w" -o bin/vsm-client ./cmd/vsm-client
go build -ldflags="-s -w" -o bin/vsm-tgbot  ./cmd/vsm-tgbot

# Запуск сервера
./bin/vsm-edge -config ./configs/server.json

# Горячая перезагрузка TLS и конфига без разрыва клиентов (Linux)
kill -HUP $(pidof vsm-edge)

# Диагностика домена / CDN с клиента
./bin/vsm-client probe -url https://cdn.example.com

# Проверка JS фронтенда панели
node --check pkg/panel/web/app.js
```

### Быстрые ориентиры для ИИ при помощи пользователю
- **Жалуется на обрывы через CDN каждые ~60 с:** проверь `transport: "xhttp"`, `xhttpMode: "packet-up"`, `packetDownlinkMaxSec: 55`, `proxy_buffering off` в Nginx и отключённый кэш CDN на пути туннеля.
- **Нужен максимум скорости на прямом VPS без CDN:** `xhttp / stream-one`, `shaperProfile: "off"`, `poolSize: 4`, `mtuHint: 1420`.
- **Жёсткий DPI/ТСПУ:** `xhttp / packet-up`, `browserProfile: "random"` (или `chrome133`), `shaperProfile: "stealth"`, `tlsFragment.enabled: true`, `echEnabled: true`, `h3Decoy: true`, `backgroundChaff: true`, живой `relayUpstream`, внешний Марковский JSON-пресет.
- **Геоблоки на VPS (ChatGPT/Netflix):** добавить `outboundRules` на локальный `socks5://127.0.0.1:40000` (Cloudflare WARP / wireproxy).
- **Слив аккаунтов:** выставить `maxUniqueIPs` (например `3` подсети `/24` за 10 мин) и `maxDevices` (HWID на `/sub/<token>`).
- **Мониторинг:** сгенерировать `metricsToken` в панели → подключить Prometheus к `/metrics` с `Authorization: Bearer <token>` → импортировать `deploy/grafana-vsm-dashboard.json`.
