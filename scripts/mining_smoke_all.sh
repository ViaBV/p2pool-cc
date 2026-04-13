#!/bin/bash
# Короткий майнинг по всем пулам (по очереди, одна GPU): WildRig sha256d/x11 + LTC /stats.
# Требует: /root/miners/wildrig-multi, OpenCL для WildRig.
# SMOKE_SKIP_DASH=1 — не гонять x11 на Dash (уже проверяли).
set -euo pipefail

DIR="$(cd "$(dirname "$0")/.." && pwd)"
CFG="$DIR/config"
HOST="${SMOKE_STRATUM_HOST:-127.0.0.1}"
WR="/root/miners/wildrig-multi"
SECS="${SMOKE_MINING_SECS:-22}"
SKIP_DASH="${SMOKE_SKIP_DASH:-0}"

get_kv() {
  local f="$1" key="$2"
  grep -E "^[[:space:]]*${key}=" "$f" 2>/dev/null | head -1 | cut -d= -f2- | tr -d '\r' || true
}

need_bin() {
  [[ -x "$1" ]] || { echo "Нет бинарника: $1" >&2; exit 1; }
}

need_bin "$WR"
# pooler minerd не умеет Stratum v1 (лезет в getwork → HTML от p2pool) — LTC проверяем через /stats

echo "=== Mining smoke (each ~${SECS}s, sequential) host=$HOST skip_dash=${SKIP_DASH} ==="
date

run_wr() {
  local algo="$1" port="$2" user="$3"
  echo "--- wildrig $algo @ ${HOST}:${port} user=${user} ---"
  # timeout возвращает 124 — не валим весь скрипт при set -o pipefail
  ( timeout "$SECS" "$WR" -a "$algo" -o "stratum+tcp://${HOST}:${port}" -u "${user}.smoke_sh" -p x 2>&1 || true ) \
    | tail -25
  echo ""
}

run_ltc_stats() {
  local port="$1"
  echo "--- litecoin: HTTP /stats (GPU scrypt — отдельный майнер со Stratum; WildRig без scrypt) ---"
  if curl -sS --max-time 5 "http://${HOST}:${port}/stats" | python3 -c "
import sys, json
d = json.load(sys.stdin)
print('  job_id:', d.get('job_id'))
print('  daemon_synced:', d.get('daemon_synced'))
print('  stratum_port:', d.get('stratum_port'))
print('  stratum_authorized_sessions:', d.get('stratum_authorized_sessions'))
" 2>/dev/null; then
    :
  else
    echo "  FAIL: no JSON from http://${HOST}:${port}/stats"
  fi
  echo ""
}

# Bitcoin SHA256d
a="$(get_kv "$CFG/bitcoin.conf" address)"; p="$(get_kv "$CFG/bitcoin.conf" stratum_port)"; p="${p:-9334}"
[[ -n "$a" ]] && run_wr sha256d "$p" "$a"

# Bitcoin Cash SHA256d
a="$(get_kv "$CFG/bitcoincash.conf" address)"; p="$(get_kv "$CFG/bitcoincash.conf" stratum_port)"; p="${p:-9338}"
[[ -n "$a" ]] && run_wr sha256d "$p" "$a"

# DigiByte SHA256d
a="$(get_kv "$CFG/digibyte.conf" address)"; p="$(get_kv "$CFG/digibyte.conf" stratum_port)"; p="${p:-5027}"
[[ -n "$a" ]] && run_wr sha256d "$p" "$a"

# Dash X11
if [[ "$SKIP_DASH" != "1" ]]; then
  a="$(get_kv "$CFG/dash.conf" address)"; p="$(get_kv "$CFG/dash.conf" stratum_port)"; p="${p:-7903}"
  [[ -n "$a" ]] && run_wr x11 "$p" "$a"
else
  echo "--- dash: пропуск (SMOKE_SKIP_DASH=1) ---"
  echo ""
fi

# Litecoin: Stratum уже проверяется в stratum_smoke_test.py; здесь — веб-статус пула
p="$(get_kv "$CFG/litecoin.conf" stratum_port)"; p="${p:-9327}"
run_ltc_stats "$p"

echo "=== Mining smoke done ==="
date
