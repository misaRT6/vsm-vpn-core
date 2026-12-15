# VSM — Video Segment Masking

![Go](https://img.shields.io/badge/Go-1.22+-00ADD8?style=flat-square&logo=go&logoColor=white)
![Crypto](https://img.shields.io/badge/Crypto-X25519%20%2B%20ChaCha20--Poly1305-10b981?style=flat-square)
![JA4](https://img.shields.io/badge/JA4-Chrome%20133%20uTLS-3b82f6?style=flat-square)
![Panel](https://img.shields.io/badge/Web%20Panel-3x--ui%20style-6366f1?style=flat-square)

**VSM (Video Segment Masking)** — это полностью переписанная с нуля и доработанная альтернатива **VLESS** на Go со встроенной веб-панелью управления в стиле **3x-ui**, универсальной маскировкой под любой сайт и защитой от современных DPI / ТСПУ.

> [!WARNING]
> **Дисклеймер:** этот проект — **чистый вайб-код**, сделанный ради эксперимента и тестов. Автор **ни за что не отвечает** — ни за работоспособность, ни за безопасность, ни за последствия использования. Всё, что вы запускаете, вы запускаете **исключительно на свой страх и риск** («AS IS») (Буду благодарен любой вашей помощи).

---

## Зачем это нужно (чем VSM отличается от VLESS)

Классический **VLESS** хорош своей лёгкостью, но у него есть известные слабые места против современных DPI, ML-классификаторов «TLS-in-TLS» и активного пробинга. **VSM** берёт идею лёгкого stateless-транспорта VLESS и переписывает транспортный и маскировочный слой с нуля:

| Параметр | Обычный VLESS | VSM (Video Segment Masking) |
|---|---|---|
| **Рукопожатие** | Статичный UUID в заголовке потока | Эфемерный **X25519 + ChaCha20-Poly1305**, динамический `userTag`, 0 magic-байтов |
| **Поведение до туннеля** | Сразу открывает прокси-поток | Эмулирует реальный заход браузера на сайт-приманку (HTML → CSS/JS/IMG → WS) |
| **Защита от «TLS-in-TLS»** | Фиксированные длины пакетов | Адаптивный padding на первых 12 пакетах + рандомизация чанков (126 уникальных длин на 200 одинаковых 517B пакетов) |
| **Keepalive** | Периодическая пила | Рандомный **Jitter Heartbeat** (19–53 сек, случайный размер) |
| **Маскировка под сайты** | Жёсткий fallback / REALITY SNI | **Camouflage Studio**: любой сайт-приманка + выбор страниц + стратегии (`random` / `weighted` / `sequential` / `fixed`) + авто-парсер ссылок |
| **Фоновый трафик** | Отсутствует | **EcoCache**: догрузка реальных ассетов/превью приманки в рамках % бюджета |
| **Панель управления** | Ставится отдельно (3x-ui) | Встроена прямо в бинарник сервера (`embed.FS`), с Hot-Reload без перезапуска |

---

## Как работает туннель

```mermaid
flowchart LR
    A["Клиент (uTLS Chrome/Firefox/Safari)"] --> B["TLS SNI-фрагментация"]
    B --> C["Визит на сайт-приманку<br/>HTML + CSS/JS/IMG"]
    C --> D["WebSocket Upgrade<br/>(/live/chat/* или свой путь)"]
    D --> E["X25519 + ChaCha20-Poly1305<br/>+ Anti-Replay NonceCache"]
    E --> F["Yamux (TCP + UDP)"]
    F --> G["Интернет (SSRF & ACL фильтр)"]
    D -. "Обычный юзер / DPI-бот" .-> H["Reverse-Proxy на реальный сайт-приманку"]
```

---

## Возможности

### Протокол и криптография
- **X25519 + ChaCha20-Poly1305 AEAD** с уникальными ключами `C2S` / `S2C` на каждую сессию.
- **0 статических байт** — побайтовый тест на 32 сессиях подтверждает отсутствие даже 3-байтных пересечений (`staticOffsets=0`, энтропия **`7.95–7.998 bits/byte`**).
- **Anti-Replay `NonceCache` за O(1)** — кольцевой буфер с жёстким потолком `65 536` записей (защита от OOM и CPU DoS).
- **Constant-Time поиск пользователя** — нет timing-утечки позиции ключа.
- **TCP + UDP** поверх Yamux с пулом соединений, ротацией и встроенным **DoH (DNS-over-HTTPS)**.

### Обход DPI / ТСПУ и отпечатки JA3 / JA4
- **uTLS профили**: `Chrome` (по умолчанию, с реальными `GREASE` и `Sec-CH-UA`), `Edge`, `Firefox`, `Safari`, `iOS`, `Random`.
- **TLS SNI-фрагментация**: режет первый `ClientHello` сквозь домен SNI на естественные TCP-фрагменты.
- **Anti-Probing**:
  - `Per-IP Rate Limiter` (превышение лимита прозрачно уходит на сайт-приманку).
  - `Anti-Probe Jitter` при отклонении битых бинарных пакетов (устраняет 0ms timing-оракул).
  - Строгий `Same-Origin` на WebSocket Upgrade.
  - Жёсткий `SetReadLimit` (`4 KB` до авторизации, `256 KB` в сессии).
- **SSRF-защита и Outbound ACL**: блокировка `127.0.0.0/8`, `::1`, `::ffff:127.0.0.1`, `0.0.0.0/8`, RFC1918, CGNAT, Cloud Metadata (`169.254.169.254`), плюс настраиваемые списки доменов (`*.ads.example`), CIDR и портов (`25`, `445`, `6881`).

### Встроенная веб-панель `VSM Control`
Работает из того же бинарника без Nginx, Node.js и баз данных (авторизация `scrypt` + `HttpOnly SameSite=Strict` + защита от брутфорса):
- **Обзор и статус** — быстрая настройка за 3 шага, SVG-датчики (RAM, сессии, handshake, NonceCache), живой график скорости ↑/↓.
- **Клиенты и ключи** — создание по одному или пачкой (до 100 шт.), квоты трафика (ГБ), сроки действия, лимит устройств, **реальный PNG QR-код**, ссылки `vsm://`, подписки `/sub/<token>`, экспорт `client.json`.
- **Кто онлайн** — живые сессии в реальном времени с кнопкой **Отключить (Kick)**.
- **Маскировка сайта (Camouflage Studio)** — любой сайт-приманка, кнопка **«Сканировать страницы»** (автопарсинг ссылок и ассетов), режимы `Rutwis` / `Auto-Crawl` / `Custom`, выбор стратегии и **Hot-Reload** без перезапуска.
- **Защита от DPI / ТСПУ** — кнопка «Оптимально для ТСПУ / РФ», выбор uTLS-браузера, SNI-фрагментация, EcoCache, пул, ротация, DoH, Yamux.
- **TLS, Пароль и Бэкап** — инспектор сертификата, генерация ECDSA P-256 сертификата в 1 клик, смена пароля, бэкап и восстановление `server.json`.

---

## Быстрый старт

Требуется **Go 1.22+**.

### 1. Сборка

**Linux / macOS:**
```bash
git clone https://github.com/misaRT6/vsm-vpn.git
cd vsm-vpn
go build -o bin/vsm-edge ./cmd/rutwis-edge
go build -o bin/vsm-client ./cmd/rutwis-client
```

**Windows (`cmd.exe`):**
```cmd
go build -o bin\rutwis-edge.exe ./cmd/rutwis-edge
go build -o bin\rutwis-client.exe ./cmd/rutwis-client
```

### 2. Генерация конфига и запуск сервера

**Linux:**
```bash
./bin/vsm-edge keygen \
  -out-dir ./configs \
  -domain https://your-domain.com \
  -decoy https://example.org \
  -panel-addr 127.0.0.1:2053 \
  -panel-pass StrongPass123

./bin/vsm-edge -config ./configs/server.json
```

**Windows (`cmd.exe`):**
```cmd
bin\rutwis-edge.exe keygen -out-dir configs -domain https://your-domain.com -decoy https://example.org -panel-addr 127.0.0.1:2053 -panel-pass admin
bin\rutwis-edge.exe -config configs\server.json
```

Откройте панель в браузере: **`http://127.0.0.1:2053`**

> На VPS держите панель на `127.0.0.1:2053` и открывайте её через SSH-туннель:
> ```bash
> ssh -L 2053:127.0.0.1:2053 root@your-server-ip
> ```

### 3. Запуск CLI-клиента
```bash
./bin/vsm-client -config ./configs/client.json
```
Локальные прокси:
- **SOCKS5:** `127.0.0.1:10808`
- **HTTP:** `127.0.0.1:10809`

Формат URI для клиентов:
```text
vsm://<user_psk_hex>@<host>:<port>?pub=<server_pub_hex>&sni=<domain>&wsPath=/ws/events&camoMode=auto#VSM-main
```

---

## Проверка отпечатков JA3 / JA4 и тесты

Запуск всего набора тестов (E2E, TSPU-песочница, wire-аудит JA3/JA4, побайтовый поиск 3-байтных сигнатур, фаззинг, SSRF/ACL, стресс-тесты панели):

```bash
go test -v -count=1 ./...
```

### Реальные результаты wire-аудита

| Профиль на проводе | JA4 (FoxIO) | GREASE | ALPN |
|---|---|---|---|
| Go `crypto/tls` *(палевный эталон)* | `t13d1312h2_f57a46bbacb6_f50d94e863eb` | `false` | `h2, http/1.1` |
| **VSM HTTPS (Chrome)** | **`t13d1516h2_8daaf6152771_d8a2da3f94cd`** | **`true`** | `h2, http/1.1` |
| **VSM WSS (Chrome)** | **`t13d1516h1_8daaf6152771_d8a2da3f94cd`** | **`true`** | `http/1.1` |
| **VSM (Edge)** | `t13d1515h2_8daaf6152771_de4a06bb82e3` | `true` | `h2, http/1.1` |
| **VSM (Firefox)** | `t13d1715h2_5b57614c22b0_5c2c66f702b0` | `false` | `h2, http/1.1` |
| **VSM (Safari)** | `t13d2014h2_a09f3c656075_14788d8d241b` | `true` | `h2, http/1.1` |
| **VSM (iOS)** | `t13d2613h2_2802a3db6c62_845d286b0d67` | `true` | `h2, http/1.1` |

- **Handshake (32 сессии):** `0` статических смещений, `0` общих 3-байтных сигнатур, энтропия `7.95 bits/byte`.
- **Туннель AEADWSConn (200 × 517B одинаковых пакетов):** `126` уникальных длин, энтропия `7.9988 bits/byte`, `0` утечек открытого текста.
- **Сырой TCP-провод:** `0` открытых HTTP/WS/VPN заголовков.
- **Скорость в TSPU-песочнице:** `65–125 MB/s BiDi`, RTT `~1.7–2.5 ms`.

---

## Структура репозитория

```text
├── cmd/
│   ├── rutwis-edge/         # Сервер VSM Edge + keygen + встроенная панель
│   └── rutwis-client/       # CLI-клиент (SOCKS5 + HTTP)
├── pkg/
│   ├── proto/               # X25519 + ChaCha20-Poly1305, NonceCache O(1), AEADWSConn
│   ├── camouflage/          # uTLS, SNI Frag, EcoCache, Auto/Custom/Rutwis, Site Probe
│   ├── rutwisvpn/           # EdgeServer, Reverse-Proxy, ACL/SSRF, Live Sessions, Client Pool
│   └── panel/               # Веб-панель VSM Control (scrypt, REST API, QR, ECDSA TLS, UI)
├── e2e_test.go                      # E2E туннель + проброс обычного WS-чата
├── tspu_sandbox_test.go             # Эмулятор ТСПУ/DPI + бенчмарк
├── ja3_ja4_rutwis_audit_test.go     # Wire-аудит JA3/JA4 и заголовков
├── byte_forensics_signature_test.go # Побайтовая криминалистика (3-байтные n-граммы)
├── torture_adversarial_test.go      # Фаззинг, DoS, SSRF, квоты, Kick, Brute-force
└── security_panel_test.go           # Тесты панели, подписок, QR и Hot-Reload
```

---

## Безопасность

- `configs/server.json`, `configs/client.json` и `*.pem` добавлены в `.gitignore` — **никогда не коммитьте приватные ключи в репозиторий**.
- После первого запуска смените пароль панели во вкладке **«TLS, Пароль и Бэкап»**.
- В продакшене оставляйте включённой **защиту от SSRF** (блокировку локальных сетей сервера).
