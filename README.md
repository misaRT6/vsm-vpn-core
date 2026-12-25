# VSM — Video Segment Masking

![Go](https://img.shields.io/badge/Go-1.24+-00ADD8?style=flat-square&logo=go&logoColor=white)
![Transport](https://img.shields.io/badge/Transport-XHTTP%20over%20HTTP%2F2%20%2B%20WSS-10b981?style=flat-square)
![Crypto](https://img.shields.io/badge/Crypto-X25519%20%2B%20ChaCha20--Poly1305-3b82f6?style=flat-square)
![Panel](https://img.shields.io/badge/Panel-VSM%20Control%20Web%20UI-6366f1?style=flat-square)

**VSM (Video Segment Masking)** — экспериментальный VPN-протокол и сервер/клиент на Go (переписанная идея лёгкого транспорта вроде VLESS + XHTTP).  
Главная фишка протокола — **маскировка под видео-сегменты и поведение обычного человека на сайте**.

> [!WARNING]
> **Дисклеймер:** это **чистый вайб-код**, написанный ради экспериментов и тестов. Автор **ни за что не отвечает** — используйте исключительно на свой страх и риск («AS IS»). 

---

## Новое в VSM v5 (стелс-слой)

- **ECH (Encrypted ClientHello) поверх DoH** (`"echEnabled": true`). Клиент резолвит DNS HTTPS-запись (RR type 65) через существующий uTLS DoH-клиент, парсит `ECHConfigList` (RFC 3597 / SVCB / wire) с TTL-кэшем и передаёт его в TLS handshake — **SNI шифруется целиком**. Если ECH у сервера нет или отклонён — мгновенный фоллбэк на обычный ClientHello (с той же SNI-фрагментацией), отказ кэшируется на 10 минут: реконнекты не платят двойной handshake.
- **Multi-Browser Fingerprint Rotation** (`"browserProfile": "chrome133" | "firefox135" | "safari18" | "random"`). Каждый профиль согласован по всем слоям: uTLS ClientHello + HTTP/2 SETTINGS/CONNECTION_FLOW (Akamai) + User-Agent + Sec-CH-UA / Sec-Fetch / Accept-наборы + порядок заголовков. `random` фиксирует один профиль **на всю сессию клиента** — отпечаток не «скачет» внутри соединения. Старый `utlsFingerprint` продолжает работать (v2–v4 совместимость); Chrome 133 сохраняет точные значения v4.
- **0-RTT TLS Session Resumption.** Per-origin LRU-кэш TLS-сессий (64 origin'а), общий для H2/H1/WSS-соединений: повторные конны к тому же CDN переиспользуют Session Tickets, как настоящий браузер, вместо полного ECDHE-handshake каждый раз.
- **Domain Fronting** (`"hostHeader": "front.example.com"`). TLS SNI всегда остаётся на CDN-домене, а HTTP `Host`/`:authority` и Origin уходят на фронтовый домен. Экспортируется в `vsm://`-ссылку параметром `&host=`.
- **Adaptive MTU Chunking** (`"mtuHint": 1380`, диапазон 1200–1500). Порог слияния аплинка адаптируется под MTU сотовой сети (4G/5G) — чанки ложатся в MTU без IP-фрагментации.
- **Edge AdBlock / Anti-Tracker** (`"adblockEnabled": true` + опциональный `"adblockListFile"`). Встроенный базовый список трекеров + свои hosts/domains-списки; O(1)-проверка домена **до `net.Dial`** (без перебора списка, рассчитано на 60k+ пользователей), счётчик `vsm_adblock_blocked_total` в `/metrics`, hot-reload списка без перезапуска.
- **Background Decoy Chaff** (`"backgroundChaff": true`, по умолчанию выключено). В простое дольше случайных 45–120 с (джиттер, анти-периодичность) клиент делает 1–2 лёгких GET мелких ассетов сайта-приманки в том же HTTP/2-соединении — idle-туннель больше не выглядит «мёртвым» соединением; при активном трафике chaff полностью глушится.
- **CLI-диагностика CDN:** `vsm-client probe -config client.json` (или `probe -urls "https://cdn1,..." -count 3`) — RTT каждого CDN, поддержка H2 и анонс H3 (Alt-Svc), «утечки кэширования» (Age / X-Cache / CF-Cache-Status / Cache-Control), стабильность серии запросов (proxy для packet-up) и ранжированная таблица.

---

## Как это работает (простыми словами)

Обычные VPN сразу после TLS открывают прокси-туннель, из-за чего DPI / ТСПУ легко отличают их от обычного браузера. **VSM ведёт себя как живой человек, который открыл сайт и смотрит видео:**

1. **На вашем VPN-домене работает настоящий сайт (сайт-приманка).**  
   В панели можно указать любой сайт — свой (стриминг, блог, витрина) или сторонний. Если на домен зайдёт обычный пользователь из браузера или проверочный бот провайдера — откроется живой сайт, по которому можно кликать, без каких-либо следов VPN.
2. **Клиент заходит на сайт как обычный браузер с человеческими паузами.**  
   Перед поднятием туннеля клиент подключается с браузерным uTLS (Chrome / Firefox / Safari / Edge / iOS) по настоящему HTTP/2, открывает главную страницу, подгружает стили/скрипты/картинки и переходит по страницам с естественными паузами (0.9–2.8 сек). В панели можно задать свой список страниц (случайно, по весам или по очереди) либо включить авто-обход.
3. **Маскировка под видео-сегменты (Video Segment Masking).**  
   В видео-режиме клиент открывает реальный каталог/плейлист (`.m3u8`), тянет превью и периодически в фоне подгружает настоящие видео-чанки (`.ts`) в пределах пары процентов от общего трафика (**EcoCache**).
4. **Сам VPN-туннель идёт по XHTTP over HTTP/2 как поток видео-сегмента.**  
   После захода на сайт клиент открывает HTTP/2 `POST` на путь видео-сегмента (`/live/hls/stream/{channel}/chunk-{seq}.ts`, `Content-Type: video/mp2t`) поверх того же TLS/HTTP2 соединения и гонит внутри зашифрованный поток (**X25519 + ChaCha20-Poly1305 + Yamux TCP/UDP**):
   - Обычные запросы браузера или активные пробы DPI по этому же адресу прозрачно уходят на сайт-приманку без ошибок.
   - Если перед сервером стоит прокси без HTTP/2, клиент автоматически переключается на резервный **WSS** (один раз, без лишних попыток).
   - Стартует с **1 слота** и лениво масштабируется до 6 слотов только под нагрузкой; крупные потоки формируются под стандартные 16 КБ TLS-рекорды, а живучесть держит случайный jitter-heartbeat (19–53 сек) без периодических пиков.

```mermaid
flowchart LR
    A["VSM-клиент (как обычный браузер)"] --> B["Открывает сайт-приманку по HTTP/2<br/>главная → ресурсы → страницы с паузами"]
    B --> C["Тянет видео-сегменты (.m3u8 / .ts)<br/>и превью в фоне"]
    C --> D["VPN-туннель XHTTP over HTTP/2<br/>POST /live/hls/stream/.../chunk-*.ts<br/>X25519 + ChaCha20-Poly1305"]
    D --> E["Интернет (TCP + UDP)"]
    D -. "Обычный браузер или бот DPI" .-> F["Открывается обычный живой сайт"]
```

---

## Производительность и безопасность

- **O(1) аутентификация:** 1 X25519 ECDH + XOR-маска `userID` + поиск в хэш-таблице (~63 мкс на handshake, рассчитано на десятки тысяч пользователей без O(N) перебора).
- **Защита от повторов (Replay):** 32-шардовый `NonceCache` на 262 144 записей + окно времени `±5 мин`.
- **Экономия памяти:** пулы буферов (`sync.Pool`), in-place AEAD расшифровка (~100 КБ RAM на активный туннель).
- **Анти-SSRF и ACL:** встроенная блокировка приватных сетей (loopback, RFC1918, CGNAT, link-local), фильтры по доменам, CIDR, портам, лимиты трафика/сессий и мгновенный kick при отключении пользователя.
- **Graceful Shutdown:** корректное завершение по `SIGINT`/`SIGTERM` с сохранением накопленной статистики трафика.

---

## Быстрый старт (сервер + клиент)

В репозитории есть исходники **и сервера (`vsm-edge`), и клиента (`vsm-client`)**.

### 1. Сборка из исходников

**Linux / macOS:**
```bash
git clone https://github.com/misaRT6/vsm-vpn-core.git
cd vsm-vpn-core
go build -o bin/vsm-edge ./cmd/vsm-edge
go build -o bin/vsm-client ./cmd/vsm-client
```

**Windows (PowerShell):**
```powershell
git clone https://github.com/misaRT6/vsm-vpn-core.git
cd vsm-vpn-core
go build -o bin\vsm-edge.exe .\cmd\vsm-edge
go build -o bin\vsm-client.exe .\cmd\vsm-client
```

### 2. Запуск сервера (VPS)

```bash
# 1) Генерация ключей, configs/server.json и готового configs/client.json
#    (если -panel-pass не указан, сгенерируется случайный пароль и выведется в консоль):
./bin/vsm-edge keygen \
  -out-dir ./configs \
  -domain https://your-domain.com \
  -decoy https://example.org \
  -panel-addr 127.0.0.1:2053 \
  -panel-pass StrongPass123 \
  -xhttp-mode packet-up \
  -fallback-cdns "https://cdn1.example.ru,https://cdn2.example.com" \
  -packet-downlink-max-sec 55

# 2) Запуск Edge-сервера + встроенной веб-панели:
./bin/vsm-edge -config ./configs/server.json
```

> Для прямого HTTPS/HTTP2 без Nginx укажите `tlsCertFile` и `tlsKeyFile` в `configs/server.json` (или сгенерируйте ECDSA-сертификат в веб-панели).  
> Веб-панель по умолчанию слушает `http://127.0.0.1:2053` — открывайте с VPS через SSH-туннель:
> ```bash
> ssh -L 2053:127.0.0.1:2053 root@your-vps
> ```

### 2b. Запуск сервера в Docker

```bash
docker build -t vsm-edge .
docker run -d --name vsm-edge --restart unless-stopped \
  -p 8443:8443 -p 127.0.0.1:2053:2053 \
  -v $(pwd)/configs:/etc/vsm-edge \
  -e DOMAIN=your-domain.com \
  -e DECOY_URL=https://example.org \
  -e PANEL_PASS=StrongPass123 \
  vsm-edge
```

### 3. Запуск клиента на ПК

Возьмите `client.json` из `configs/client.json` или скачайте прямо из веб-панели (**«QR / Конфиг» → «Скачать client.json»**):

**Linux / macOS:**
```bash
./bin/vsm-client -config client.json
```

**Windows (PowerShell / cmd):**
```powershell
.\bin\vsm-client.exe -config client.json
```

Клиент поднимает локальные прокси:
- **SOCKS5 (TCP + UDP):** `127.0.0.1:10808` (Telegram, браузеры, `curl --socks5-hostname 127.0.0.1:10808 https://api.ipify.org`)
- **HTTP Proxy:** `127.0.0.1:10809` (можно указать в системном прокси ОС)

Параметр `"transport"` в `client.json`:
- не указан / `"auto"` — сначала пробует **XHTTP over HTTP/2**, при отсутствии HTTP/2 на сервере один раз переключается на **WSS**;
- `"xhttp"` — строго **XHTTP over HTTP/2**;
- `"ws"` — классический **WSS**.

Параметр `"xhttpMode"`:
- `"stream-one"` — один двунаправленный HTTP/2-поток (быстро на прямом соединении);
- `"packet-up"` — серия независимых POST (uplink) + длинный ротируемый GET (downlink) с Zero-Drop resumption. Предназначен для **буферизирующих CDN: Яндекс CDN / Gcore, TurboFlair, CDNvideo, cdnnow!, Cloudflare**.

### Multi-CDN failover

В `client.json` (и в генераторе профиля панели) можно задать резервные CDN-домены:

```json
"camouflage": {
  "baseUrl": "https://your-domain.com",
  "fallbackBaseUrls": ["https://cdn1.example.ru", "https://cdn2.example.com"],
  "packetDownlinkMaxSec": 55
}
```

- При падении/502/504/блокировке текущего CDN клиент автоматически уходит на следующий живой — и на старте, и в рантайме.
- **Анти-DPI:** перед подъёмом туннеля на новом CDN клиент всегда выполняет натуральный заход на сайт (EmulateVisit: главная, статика, `watch.html`, Cookie и serverTime с человеческими паузами) — голых POST/GET на новый домен не бывает.
- При переключении сбрасываются кэш IP и пометка «нет HTTP/2» от старого CDN.
- Ротация downlink-GET (`packetDownlinkMaxSec`, 45–90 с; по умолчанию 45–55) — укладывается в 60s origin timeout Яндекс CDN / CDNvideo / cdnnow!; под Cloudflare ставьте 90.

---

## Встроенная веб-панель (`VSM Control`)

Встроена прямо в `vsm-edge` (без внешней БД, хэширование паролей `scrypt`, защита от брутфорса, подписанные HttpOnly-cookie):

- **Пользователи:** создание по одному и пачкой, лимиты трафика (ГБ), срок действия, лимит одновременных сессий, QR-коды, ссылки `vsm://`, подписки `/sub/<token>` и экспорт `client.json`.
- **Транспорт и Multi-CDN:** выбор режима (XHTTP stream-one / XHTTP packet-up / WSS), резервные CDN-домены и пресет «Оптимально под CDN (РФ)» — всё автоматически попадает в `vsm://`-ссылки и `client.json`.
- **Онлайн-сессии:** список активных подключений с живым трафиком и кнопкой **Kick**.
- **Маскировка сайта:** выбор любого сайта-приманки, сканер его реальных страниц и ассетов, выбор режима (`streaming` / `auto` / `custom`) и **Hot-Reload** без перезапуска сервера.
- **Тюнинг и безопасность:** выбор uTLS-отпечатка браузера, SNI-фрагментация, EcoCache, Rate Limit, ACL по доменам/CIDR/портам, генератор TLS-сертификатов и живые логи.

---

## Структура репозитория

```text
├── cmd/
│   ├── vsm-edge/        # Сервер + keygen + встроенная веб-панель
│   └── vsm-client/      # CLI-клиент (SOCKS5 10808 + HTTP 10809) + probe (диагностика CDN)
├── pkg/
│   ├── proto/           # X25519 + ChaCha20-Poly1305, O(1) UserRegistry, NonceCache, AEADStreamConn (XHTTP) & AEADWSConn, MTU-адаптивный шейпер
│   ├── camouflage/      # uTLS + HTTP/2 эмуляция браузера, HLS видео-сегменты, EcoCache, SNI-фрагментация, DoH, ECH, браузерные профили, 0-RTT resumption, chaff
│   ├── vsm/             # EdgeServer (XHTTP/H2 + WSS + Reverse-Proxy приманка), ACL/SSRF + AdBlock, Client Pool
│   └── panel/           # Встроенная веб-панель VSM Control
├── Dockerfile
└── entrypoint.sh
```
