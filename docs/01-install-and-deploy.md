# 1. Установка, TLS и деплой VSM v5

## Требования
- **Go 1.24+** (для сборки из исходников; нужен для `crypto/mlkem` в stdlib).
- Linux VPS (Ubuntu 22.04 / Debian 12+) или Windows для локального теста.
- Домен, направленный на ваш VPS (или на ваш CDN, который проксирует на VPS).

---

## Вариант A: Быстрый деплой на Linux VPS (`deploy.sh`)

```bash
git clone https://github.com/misaRT6/vsm-vpn-core.git
cd vsm-vpn-core
sudo bash deploy/deploy.sh
```

Скрипт соберёт бинарники, настроит `systemd`-сервис `vsm-edge` и подготовит конфиг.

## Вариант B: Docker Compose (VSM + Prometheus + Grafana)

```bash
cd deploy
docker compose -f docker-compose.prod.yml up -d --build
```

Дашборд Grafana уже лежит в `deploy/grafana-vsm-dashboard.json`.

## Вариант C: Ручная сборка

### Linux / macOS
```bash
go build -ldflags="-s -w" -o bin/vsm-edge   ./cmd/vsm-edge
go build -ldflags="-s -w" -o bin/vsm-client ./cmd/vsm-client
go build -ldflags="-s -w" -o bin/vsm-tgbot  ./cmd/vsm-tgbot
```

### Windows (PowerShell)
```powershell
go build -ldflags="-s -w" -o bin\vsm-edge.exe   .\cmd\vsm-edge
go build -ldflags="-s -w" -o bin\vsm-client.exe .\cmd\vsm-client
go build -ldflags="-s -w" -o bin\vsm-tgbot.exe  .\cmd\vsm-tgbot
```

Запуск:
```bash
./bin/vsm-edge -config ./configs/server.json
```

---

## Первичная настройка панели

1. Откройте `http://<IP>:2053` (по умолчанию логин `admin`, пароль `admin`).
2. **Сразу смените пароль** во вкладке **«Система» → «Пароль входа»**.
3. Во вкладке **«Маршрутизация»** укажите ваш публичный домен (например `vpn.example.com:443`) и нажмите **«Сохранить (Hot-Reload)»**.
4. Рекомендуется закрыть порт панели `2053` файрволом наружу и открывать его только через SSH-туннель:
   ```bash
   ssh -L 2053:127.0.0.1:2053 root@your-vps
   ```

---

## Настройка TLS-сертификатов

### Способ 1: VSM сам принимает TLS (порт `443`)
- Укажите пути к сертификату Let's Encrypt в `configs/server.json` (или во вкладке **«Система»**):
  ```json
  "listenAddr": "0.0.0.0:443",
  "tlsCertFile": "/etc/letsencrypt/live/example.com/fullchain.pem",
  "tlsKeyFile": "/etc/letsencrypt/live/example.com/privkey.pem"
  ```
- Для локальных тестов во вкладке **«Система»** есть кнопка **«Создать сертификат»** — генерирует самоподписанный ECDSA P-256 сертификат на 365 дней.

### Способ 2: VSM за Nginx (или Caddy)
Если на сервере уже стоит Nginx на `:443`, запустите `vsm-edge` на `127.0.0.1:8443` без TLS (`tlsCertFile: ""`), а в Nginx проксируйте:

```nginx
location / {
    proxy_pass http://127.0.0.1:8443;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_buffering off;
    proxy_request_buffering off;
    proxy_read_timeout 120s;
}
```

> **Важно:** `proxy_buffering off;` и `proxy_request_buffering off;` обязательны, чтобы потоки `packet-up` и `stream-one` не тормозили.

---

## Горячая перезагрузка (Hot-Reload) и Graceful Draining

- **Обновление сертификата Let's Encrypt без разрыва клиентов:**
  В `certbot` post-hook добавьте:
  ```bash
  kill -HUP $(pidof vsm-edge)
  ```
  Или нажмите кнопку **«Reload TLS/Config»** в панели во вкладке **«Система»**. Активные VPN-сессии не рвутся.
- **Плавный рестарт сервера:** при `SIGTERM`/`SIGINT` сервер перестаёт принимать новые соединения и даёт активным сессиям корректно завершить передачу (Graceful Draining).
