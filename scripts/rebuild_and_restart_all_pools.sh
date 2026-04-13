#!/usr/bin/env bash
# Пересборка p2pool-cc и перезапуск всех известных systemd-юнитов пулов на этой машине.
# Один бинарник и web/classic обслуживают все сети (BTC/LTC/BCH/DASH/DGB) — после make все пулы получают новый код.
# Запуск из корня репозитория или как: ./scripts/rebuild_and_restart_all_pools.sh
# Требует: cmake, make; для restart — права на systemctl (root или sudo).

set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/build"
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j"$(nproc)"
echo "[+] Сборка: $ROOT/build/p2pool-cc"

SUDO=()
if [[ $(id -u) -ne 0 ]]; then
  SUDO=(sudo)
fi

UNITS=(p2pool-cc-btc p2pool-cc-ltc p2pool-cc-bch p2pool-cc-dash p2pool-cc-dgb)
any=0
# Если unit-файлы в /etc/systemd/system/ менялись вручную — без reload systemd ругается
"${SUDO[@]}" systemctl daemon-reload 2>/dev/null || true

for u in "${UNITS[@]}"; do
  if systemctl cat "${u}.service" &>/dev/null; then
    any=1
    echo "[*] systemctl restart ${u}.service ..."
    "${SUDO[@]}" systemctl restart "${u}.service" && echo "[+] OK ${u}" || echo "[!] Ошибка restart ${u}"
  fi
done

if [[ "$any" -eq 0 ]]; then
  echo "[!] Юниты ${UNITS[*]} не найдены в systemd."
  echo "    Вручную на каждом пуле: cd $ROOT && ./run-pool.sh <bitcoin|litecoin|bitcoincash|digibyte|dash>"
  echo "    Или: systemctl enable --now p2pool-cc-btc.service (и т.д.) из systemd/*.example"
fi
