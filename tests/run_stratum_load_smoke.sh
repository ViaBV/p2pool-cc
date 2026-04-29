#!/usr/bin/env bash
# ctest helper: minimal StratumAsioServer + short load (Linux + Asio build only).
set -euo pipefail
BIN="${1:?usage: $0 /path/to/p2pool-cc}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PORT="${STRATUM_SMOKE_PORT:-19447}"

"$BIN" --stratum-asio-test --stratum-asio-test-port "$PORT" >/dev/null 2>&1 &
PID=$!

cleanup() {
  kill "$PID" 2>/dev/null || true
  wait "$PID" 2>/dev/null || true
}
trap cleanup EXIT

sleep 0.4

python3 "$ROOT/tests/stratum_load_test.py" \
  --host 127.0.0.1 \
  --port "$PORT" \
  --clients 10 \
  --duration 5 \
  --read-timeout 6 \
  --min-submit-responses 40 \
  --max-socket-errors 0
