# VSM — Video Segment Masking

![Go](https://img.shields.io/badge/Go-1.22+-00ADD8?style=flat-square&logo=go&logoColor=white)
![Crypto](https://img.shields.io/badge/Crypto-X25519%20%2B%20ChaCha20--Poly1305-10b981?style=flat-square)
![JA4](https://img.shields.io/badge/JA4-Chrome%20133%20uTLS-3b82f6?style=flat-square)
![Panel](https://img.shields.io/badge/Web%20Panel-3x--ui%20style-6366f1?style=flat-square)

**VSM (Video Segment Masking)** — кастомный Anti-DPI VPN-протокол и сервер/клиент на Go, вдохновлённый идеей лёгкого транспорта **VLESS**, но объединяющий транспорт, поведенческую маскировку браузера и веб-панель управления в стиле **3x-ui** в одном бинарнике.

> [!WARNING]
> **Дисклеймер:** проект написан в режиме вайб-кодинга ради экспериментов и тестов. Автор **ни за что не отвечает** — используйте исключительно на свой страх и риск («AS IS»).

---

## Чем VSM отличается от связки VLESS + TLS / REALITY / Vision

Сам по себе **VLESS** — это только лёгкий прокси-протокол, а маскировкой и паддингом в Xray занимаются отдельные слои (**TLS / REALITY / XTLS-Vision**). **VSM** решает другую задачу — он маскирует не только TLS-рукопожатие, но и **само поведение клиента до и во время туннеля**:

| Слой | VLESS + REALITY / Vision (Xray) | VSM |
|---|---|---|
| **Рукопожатие** | UUID внутри TLS/REALITY (с паддингом Vision на старте) | Эфемерный **X25519 + ChaCha20-Poly1305**, динамический `userTag`, 0 статических байт (энтропия `7.95+ bits/byte`) |
| **Что происходит ДО туннеля** | Сразу открывается прокси-соединение после TLS | Клиент реально заходит на сайт-приманку по HTTP/2 (`HTML → CSS/JS/IMG`), кликает по страницам и только потом делает `WebSocket Upgrade` |
| **Паддинг и длины пакетов** | XTLS-Vision паддит внутренний TLS-handshake (голый VLESS over WS — нет) | Адаптивный паддинг каждого WS-фрейма + рандомизация чанков (200 одинаковых 517B пакетов → 126 разных длин на проводе) |
| **Keepalive** | Фиксированный интервал | Рандомный **Jitter Heartbeat** (19–53 сек, случайный размер) |
| **Сайт-приманка** | REALITY SNI / fallback | **Camouflage Studio**: проксирование любого сайта + сканер его реальных страниц + выбор стратегии обхода (`random` / `weighted` / `sequential` / `fixed`) + фоновая догрузка ассетов (**EcoCache**) |
| **Панель и управление** | Нужен отдельный 3x-ui | Встроена прямо в `vsm-edge` (QR-коды, квоты, сроки, Kick онлайн-сессий, Hot-Reload) |

---

## Как этим пользоваться (клиент уже есть в репозитории!)

В этом репозитории лежат **оба бинарника**:
1. **`vsm-edge`** (`cmd/rutwis-edge`) — сервер на VPS + встроенная веб-панель.
2. **`vsm-client`** (`cmd/rutwis-client`) — **готовый клиент для Windows / Linux / macOS**, который поднимает локальные прокси **SOCKS5 (`127.0.0.1:10808`)** и **HTTP (`127.0.0.1:10809`)**. Их можно сразу указать в браузере, Telegram, системном прокси Windows/Linux или в любом проксификаторе.

*(GUI-клиенты **Sphere VPN** для Windows и Android с поддержкой импорта `vsm://` и QR-кодов выйдут отдельным релизом.)*

---

### Шаг 1. Сборка (нужен Go 1.22+)

**Linux / macOS:**
```bash
git clone https://github.com/misaRT6/vsm-vpn-core.git
cd vsm-vpn-core
go build -o bin/vsm-edge ./cmd/rutwis-edge
go build -o bin/vsm-client ./cmd/rutwis-client
```

**Windows (`cmd.exe`):**
```cmd
git clone https://github.com/misaRT6/vsm-vpn-core.git
cd vsm-vpn-core
go build -o bin\vsm-edge.exe ./cmd/rutwis-edge
go build -o bin\vsm-client.exe ./cmd/rutwis-client
```

---

### Шаг 2. Поднять сервер на VPS

```bash
# 1. Сгенерировать ключи, server.json и готовый client.json:
./bin/vsm-edge keygen \
  -out-dir ./configs \
  -domain https://your-domain.com \
  -decoy https://example.org \
  -panel-addr 127.0.0.1:2053 \
  -panel-pass StrongPass123

# 2. Запустить сервер + веб-панель:
./bin/vsm-edge -config ./configs/server.json
```

> **TLS:** в продакшене укажите пути к сертификату Let's Encrypt (`tlsCertFile` / `tlsKeyFile` в `server.json`), либо поставьте `vsm-edge` за Nginx/Caddy, либо сгенерируйте тестовый ECDSA-сертификат прямо в панели (вкладка **«TLS, Пароль и Бэкап»**).

Чтобы открыть веб-панель с домашнего ПК, прокиньте порт через SSH-туннель и откройте **`http://127.0.0.1:2053`**:
```bash
ssh -L 2053:127.0.0.1:2053 root@your-vps-ip
```

В панели можно создавать новых клиентов, выставлять квоты, менять сайт-приманку и в один клик скачивать готовый **`client.json`** (кнопка **«QR / Конфиг» → «Скачать client.json»**).

---

### Шаг 3. Поднять клиент на своём ПК и подключиться

Скопируйте `configs/client.json` с сервера (или скачайте его из веб-панели) на свой ПК и запустите клиент:

**Windows (`cmd.exe`):**
```cmd
bin\vsm-client.exe -config client.json
```

**Linux / macOS:**
```bash
./bin/vsm-client -config client.json
```

После появления строки:
```text
[rutwis-client] ГОТОВ -> SOCKS5: 127.0.0.1:10808 | HTTP Proxy: 127.0.0.1:10809
```

Подключайте трафик:
- **Весь Windows:** `Параметры → Сеть и Интернет → Прокси-сервер → Использовать прокси-сервер` → `127.0.0.1`, порт **`10809`**.
- **Браузер (Chrome/Firefox + FoxyProxy / ZeroOmega):** SOCKS5 `127.0.0.1:10808` (или HTTP `127.0.0.1:10809`).
- **Telegram:** `Настройки → Продвинутые → Тип соединения → Использовать прокси → SOCKS5` → `127.0.0.1:10808`.
- **curl (проверка IP):**
  ```bash
  curl --socks5-hostname 127.0.0.1:10808 https://api.ipify.org
  ```

---

## Как работает туннель

```mermaid
flowchart LR
    A["Клиент (uTLS Chrome/Firefox/Safari)"] --> B["TLS SNI-фрагментация"]
    B --> C["Визит на сайт-приманку<br/>HTML + CSS/JS/IMG"]
    C --> D["WebSocket Upgrade<br/>(/ws/events или /live/chat/*)"]
    D --> E["X25519 + ChaCha20-Poly1305<br/>+ Anti-Replay NonceCache O(1)"]
    E --> F["Yamux (TCP + UDP)"]
    F --> G["Интернет (SSRF & ACL фильтр)"]
    D -. "Обычный юзер / DPI-бот" .-> H["Reverse-Proxy на сайт-приманку"]
```

---

## Отпечатки JA3 / JA4 и защита от пробинга

| Профиль на проводе | JA4 (FoxIO) | GREASE | ALPN |
|---|---|---|---|
| Go `crypto/tls` *(стандартный Go)* | `t13d1312h2_f57a46bbacb6_f50d94e863eb` | `false` | `h2, http/1.1` |
| **VSM HTTPS (Chrome)** | **`t13d1516h2_8daaf6152771_d8a2da3f94cd`** | **`true`** | `h2, http/1.1` |
| **VSM WSS (Chrome)** | **`t13d1516h1_8daaf6152771_d8a2da3f94cd`** | **`true`** | `http/1.1` |
| **VSM (Edge)** | `t13d1515h2_8daaf6152771_de4a06bb82e3` | `true` | `h2, http/1.1` |
| **VSM (Firefox)** | `t13d1715h2_5b57614c22b0_5c2c66f702b0` | `false` | `h2, http/1.1` |
| **VSM (Safari)** | `t13d2014h2_a09f3c656075_14788d8d241b` | `true` | `h2, http/1.1` |
| **VSM (iOS)** | `t13d2613h2_2802a3db6c62_845d286b0d67` | `true` | `h2, http/1.1` |

- **Anti-Probing:** Per-IP Rate Limiter, Anti-Probe timing jitter при отклонении битых пакетов, строгий `Same-Origin`, лимит чтения `4 KB` до авторизации и `256 KB` в сессии.
- **SSRF & Outbound ACL:** блокировка локальных сетей/CGNAT/Cloud Metadata + настраиваемые списки доменов (`*.ads.example`), CIDR и портов (`25`, `445`, `6881`).

---

## Структура репозитория

```text
├── cmd/
│   ├── rutwis-edge/    # Сервер VSM Edge + keygen + встроенная веб-панель
│   └── rutwis-client/  # Готовый CLI-клиент (SOCKS5 10808 + HTTP 10809)
├── pkg/
│   ├── proto/          # X25519 + ChaCha20-Poly1305, NonceCache O(1), AEADWSConn
│   ├── camouflage/     # uTLS, SNI Frag, EcoCache, Auto/Custom/Rutwis, Site Probe
│   ├── rutwisvpn/      # EdgeServer, Reverse-Proxy, ACL/SSRF, Live Sessions, Client Pool
│   └── panel/          # Веб-панель VSM Control (scrypt, REST API, QR, ECDSA TLS, UI)
├── Dockerfile
└── entrypoint.sh
```
