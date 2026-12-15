#!/bin/sh
set -e

CFG_DIR="/etc/rutwis-edge"
SRV_CFG="${CFG_DIR}/server.json"

if [ ! -f "$SRV_CFG" ]; then
  echo "[rutwis-edge] Конфиг не найден — генерируем пару X25519 ключей в ${CFG_DIR}..."
  DOMAIN_URL="https://${DOMAIN:-stream.example.ru}"
  rutwis-edge keygen -out-dir "$CFG_DIR" -domain "$DOMAIN_URL" -user main
  sed -i 's|"http://127.0.0.1:3000"|"http://relay-app:3000"|g' "$SRV_CFG"
  echo "[rutwis-edge] Сгенерирован клиентский конфиг: ${CFG_DIR}/client.json"
fi

exec rutwis-edge -config "$SRV_CFG"
