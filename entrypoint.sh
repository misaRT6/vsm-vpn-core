#!/bin/sh
set -e

CFG_DIR="/etc/vsm-edge"
SRV_CFG="${CFG_DIR}/server.json"

if [ ! -f "$SRV_CFG" ]; then
  echo "[vsm-edge] Конфиг не найден — генерируем пару X25519 ключей в ${CFG_DIR}..."
  DOMAIN_URL="https://${DOMAIN:-stream.example.ru}"
  DECOY_URL="${DECOY_URL:-https://example.org}"
  PANEL_ADDR="${PANEL_ADDR:-0.0.0.0:2053}"
  PANEL_PASS="${PANEL_PASS:-admin}"
  vsm-edge keygen -out-dir "$CFG_DIR" -domain "$DOMAIN_URL" -decoy "$DECOY_URL" -panel-addr "$PANEL_ADDR" -panel-pass "$PANEL_PASS" -user main
  echo "[vsm-edge] Сгенерирован клиентский конфиг: ${CFG_DIR}/client.json"
fi

exec vsm-edge -config "$SRV_CFG"
