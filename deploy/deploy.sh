#!/usr/bin/env bash
# VSM v5 — production deploy (Ubuntu/Debian).
# Подготовка ядра: BBR, somaxconn=65535, ulimit -n 524288,
# Let's Encrypt (certbot standalone) с SIGHUP на vsm-edge после renew.
#
# Использование: sudo bash deploy/deploy.sh <domain> [panel_port]
#   <domain>      — домен сервера (A-запись должна указывать на этот хост)
#   [panel_port]  — порт панели (default 9090)

set -euo pipefail

DOMAIN="${1:?usage: deploy.sh <domain> [panel_port]}"
PANEL_PORT="${2:-9090}"

if [[ $EUID -ne 0 ]]; then
  echo "Запустите через sudo" >&2
  exit 1
fi

echo "==> [1/6] sysctl: BBR + somaxconn=65535"
cat > /etc/sysctl.d/99-vsm.conf <<EOF
# VSM v5 production tuning
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.somaxconn = 65535
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_mtu_probing = 1
EOF
sysctl --system >/dev/null

echo "==> [2/6] ulimit -n 524288 (systemd + login shell)"
cat > /etc/security/limits.d/99-vsm.conf <<EOF
*  soft nofile 524288
*  hard nofile 524288
root soft nofile 524288
root hard nofile 524288
EOF
mkdir -p /etc/systemd/system.conf.d
cat > /etc/systemd/system.conf.d/99-vsm-limits.conf <<EOF
[Manager]
DefaultLimitNOFILE=524288
EOF
systemctl daemon-reexec

echo "==> [3/6] Сборка vsm-edge (linux/amd64, CGO_ENABLED=0)"
cd "$(dirname "$0")/.."
mkdir -p bin configs/certs
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/vsm-edge ./cmd/vsm-edge
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/vsm-client ./cmd/vsm-client
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/vsm-tgbot ./cmd/vsm-tgbot

echo "==> [4/6] Let's Encrypt (certbot standalone)"
if ! command -v certbot >/dev/null; then
  apt-get update -qq && apt-get install -y -qq certbot
fi
CERT_DIR="configs/certs"
if [[ ! -f "$CERT_DIR/fullchain.pem" ]]; then
  # Останавливаем всё, что слушает 443/80, на время выдачи.
  systemctl stop vsm-edge 2>/dev/null || true
  certbot certonly --standalone -d "$DOMAIN" --non-interactive --agree-tos -m "admin@$DOMAIN" || {
    echo "certbot не смог выпустить сертификат — используйте self-signed через панель" >&2
  }
fi
if [[ -d "/etc/letsencrypt/live/$DOMAIN" ]]; then
  cp -f "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" "$CERT_DIR/fullchain.pem"
  cp -f "/etc/letsencrypt/live/$DOMAIN/privkey.pem" "$CERT_DIR/privkey.pem"
  # renew-hook: копируем свежие сертификаты + SIGHUP на vsm-edge (hot-reload TLS).
  cat > /etc/letsencrypt/renewal-hooks/deploy/vsm-reload.sh <<HOOK
#!/usr/bin/env bash
cp -f "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" "$(pwd)/$CERT_DIR/fullchain.pem"
cp -f "/etc/letsencrypt/live/$DOMAIN/privkey.pem" "$(pwd)/$CERT_DIR/privkey.pem"
pkill -HUP -x vsm-edge || true
HOOK
  chmod +x /etc/letsencrypt/renewal-hooks/deploy/vsm-reload.sh
fi

echo "==> [5/6] systemd-юнит vsm-edge"
cat > /etc/systemd/system/vsm-edge.service <<EOF
[Unit]
Description=VSM v5 Edge Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$(pwd)
ExecStart=$(pwd)/bin/vsm-edge -config $(pwd)/configs/server.json
Restart=always
RestartSec=3
LimitNOFILE=524288
# SIGHUP = hot-reload TLS/конфига без разрыва сессий
ExecReload=/bin/kill -HUP \$MAINPID

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now vsm-edge

echo "==> [6/6] Готово"
echo "  Панель:      http://$DOMAIN:$PANEL_PORT (BasePath/пароль — в configs/server.json)"
echo "  Сертификат:  $CERT_DIR/fullchain.pem (renew-hook шлёт SIGHUP на vsm-edge)"
echo "  Логи:        journalctl -u vsm-edge -f"
echo "  Аудит:       configs/audit.log, бэкапы: configs/backups/"
