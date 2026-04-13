#!/usr/bin/env bash
# Поднять демоны блокчейнов и все известные p2pool-cc / вспомогательные сервисы.
# Требует root (systemctl). См. POOL_START_COMMANDS.txt

set -euo pipefail
SUDO=()
if [[ $(id -u) -ne 0 ]]; then SUDO=(sudo); fi

"${SUDO[@]}" systemctl daemon-reload

DAEMONS=(
  p2pool-bitcoind.service
  p2pool-litecoind.service
  p2pool-bitcoincash.service
  p2pool-dash.service
  p2pool-digibyted.service
)
POOLS=(
  p2pool-cc-btc.service
  p2pool-cc-ltc.service
  p2pool-cc-bch.service
  p2pool-cc-dash.service
  p2pool-cc-dgb.service
  p2pool-server-panel.service
)

for u in "${DAEMONS[@]}"; do
  if systemctl cat "$u" &>/dev/null; then
    echo "[*] start $u"
    "${SUDO[@]}" systemctl start "$u" || echo "[!] $u failed"
  fi
done

sleep 2

for u in "${POOLS[@]}"; do
  if systemctl cat "$u" &>/dev/null; then
    echo "[*] start $u"
    "${SUDO[@]}" systemctl start "$u" || echo "[!] $u failed"
  fi
done

echo "[+] Готово. Статус: systemctl status p2pool-cc-btc.service"
