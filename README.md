# VSM — Video Segment Masking

![Go](https://img.shields.io/badge/Go-1.22+-00ADD8?style=flat-square&logo=go&logoColor=white)
![Crypto](https://img.shields.io/badge/Crypto-X25519%20%2B%20ChaCha20--Poly1305-10b981?style=flat-square)
![Panel](https://img.shields.io/badge/Web%20Panel-3x--ui%20style-6366f1?style=flat-square)

**VSM (Video Segment Masking)** — VPN-протокол на Go (переписанная идея лёгкого транспорта вроде VLESS), главная фишка которого — **маскировка под видео-сегменты и поведение самого обычного пользователя на сайте**.

> [!WARNING]
> **Дисклеймер:** это **чистый вайб-код**, сделанный ради экспериментов и тестов. Автор **ни за что не отвечает** — используйте исключительно на свой страх и риск («AS IS»).

---

## В чём главная идея VSM

Обычные VPN сразу открывают прокси-туннель после TLS, из-за чего DPI/ТСПУ легко палит их по поведению и размерам пакетов. **VSM делает иначе:**

1. **Заход как обычный живой пользователь.** Клиент с браузерным TLS-отпечатком (`uTLS` Chrome / Firefox / Safari / Edge / iOS) и SNI-фрагментацией реально открывает сайт-приманку: грузит главную страницу, CSS/JS, картинки, переходит по внутренним ссылкам или выбирает живой стрим с человеческими паузами.
2. **Маскировка под видео-сегменты (Video Segment Masking).** В стриминг-режиме клиент подтягивает настоящие HLS-плейлисты (`master.m3u8` → `variant.m3u8`), превью и в фоне периодически догружает реальные видео-сегменты (`.ts` / медиа-ассеты) через **EcoCache** в рамках небольшого % от трафика — со стороны провайдера сессия выглядит как обычный просмотр видео на сайте.
3. **Скрытый туннель поверх WebSocket.** После «прогрева» сайта клиент открывает обычный WebSocket (как чат под видео или live-обновления на сайте) и внутри гоняет зашифрованный трафик (**X25519 + ChaCha20-Poly1305 + Yamux TCP/UDP**) с рандомными размерами чанков, адаптивным паддингом и случайным Jitter Heartbeat.
4. **Любой сайт-приманка.** Если зайти на сервер обычным браузером или DPI-сканером — сервер прозрачно проксирует настоящий выбранный сайт. Можно маскироваться как под стриминг/видео, так и под **любой другой сайт** (авто-обход ссылок или свой список страниц прямо из панели).

```mermaid
flowchart LR
    A["Пользователь (uTLS браузер + SNI Frag)"] --> B["Обычный заход на сайт<br/>HTML → CSS/JS → превью"]
    B --> C["Видео-сегменты (m3u8 / .ts)<br/>+ фоновый EcoCache"]
    C --> D["WebSocket туннель<br/>X25519 + ChaCha20-Poly1305 + Yamux"]
    D --> E["Интернет (TCP + UDP)"]
    D -. "Обычный браузер / DPI-бот" .-> F["Реальный сайт-приманка (Reverse-Proxy)"]
```

---

## Быстрый старт (сервер + клиент за 2 минуты)

В репозитории есть исходники **и сервера (`vsm-edge`), и клиента (`vsm-client`)**. Нужен Go 1.22+.

### 1. Сборка

**Linux / macOS:**
```bash
git clone https://github.com/misaRT6/vsm-vpn-core.git
cd vsm-vpn-core
go build -o bin/vsm-edge ./cmd/vsm-edge
go build -o bin/vsm-client ./cmd/vsm-client
```

**Windows (`cmd.exe`):**
```cmd
git clone https://github.com/misaRT6/vsm-vpn-core.git
cd vsm-vpn-core
go build -o bin\vsm-edge.exe ./cmd/vsm-edge
go build -o bin\vsm-client.exe ./cmd/vsm-client
```

### 2. Запуск сервера (VPS)

```bash
# Генерация ключей, configs/server.json и готового configs/client.json:
./bin/vsm-edge keygen \
  -out-dir ./configs \
  -domain https://your-domain.com \
  -decoy https://example.org \
  -panel-addr 127.0.0.1:2053 \
  -panel-pass StrongPass123

# Запуск Edge-сервера + встроенной веб-панели:
./bin/vsm-edge -config ./configs/server.json
```

Веб-панель открывается на **`http://127.0.0.1:2053`** (с VPS через SSH-туннель: `ssh -L 2053:127.0.0.1:2053 root@your-vps`).

### 3. Запуск клиента на ПК

Скачайте `client.json` из панели (кнопка **«QR / Конфиг» → «Скачать client.json»**) или возьмите из `configs/client.json` и запустите:

**Windows (`cmd.exe`):**
```cmd
bin\vsm-client.exe -config client.json
```

**Linux / macOS:**
```bash
./bin/vsm-client -config client.json
```

Клиент поднимает локальные прокси:
- **SOCKS5:** `127.0.0.1:10808` (для браузера, Telegram, `curl --socks5-hostname 127.0.0.1:10808 https://api.ipify.org`)
- **HTTP Proxy:** `127.0.0.1:10809` (можно указать прямо в системном прокси Windows/Linux)

*(GUI-клиенты **Sphere VPN** для Windows и Android с поддержкой ссылок `vsm://` и QR-кодов выйдут отдельным релизом.)*

---

## Встроенная веб-панель (`VSM Control`)

Встроена прямо в `vsm-edge` (без Nginx и БД, авторизация `scrypt` + защита от брутфорса):
- **Клиенты:** создание по одному и пачкой, лимиты трафика (ГБ), сроки действия, лимит устройств, QR-коды, ссылки `vsm://`, подписки `/sub/<token>` и готовый `client.json`.
- **Кто онлайн:** живые подключения с кнопкой **Отключить (Kick)**.
- **Маскировка сайта:** выбор любого сайта-приманки, сканер реальных страниц и ассетов, выбор режима (стриминг с видео-сегментами / авто-обход / свой список страниц) и **Hot-Reload** без перезапуска.
- **Защита и ACL:** выбор браузерного uTLS-отпечатка, SNI-фрагментация, EcoCache, Rate Limit, защита от SSRF, блокировка доменов/CIDR/портов и генератор ECDSA TLS-сертификатов.

---

## Структура

```text
├── cmd/
│   ├── vsm-edge/    # Сервер + keygen + встроенная веб-панель
│   └── vsm-client/  # CLI-клиент (SOCKS5 10808 + HTTP 10809)
├── pkg/
│   ├── proto/       # X25519 + ChaCha20-Poly1305, NonceCache O(1), AEADWSConn
│   ├── camouflage/  # Эмуляция браузера, HLS видео-сегменты, EcoCache, uTLS, SNI Frag
│   ├── vsm/         # EdgeServer, Reverse-Proxy приманка, ACL/SSRF, Client Pool
│   └── panel/       # Веб-панель VSM Control
├── Dockerfile
└── entrypoint.sh
```
