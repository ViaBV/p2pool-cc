#!/bin/bash
# Полная проверка: Stratum JSON на всех сетях + короткий майнинг (WildRig) где возможно.
set -euo pipefail
DIR="$(cd "$(dirname "$0")/.." && pwd)"
export SMOKE_MINING_SECS="${SMOKE_MINING_SECS:-12}"
echo "========== 1/2 stratum_smoke_test.py =========="
python3 -u "$DIR/scripts/stratum_smoke_test.py"
echo ""
echo "========== 2/2 mining_smoke_all.sh =========="
bash "$DIR/scripts/mining_smoke_all.sh"
echo "========== done =========="
