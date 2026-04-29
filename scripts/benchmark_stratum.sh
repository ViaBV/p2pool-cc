#!/usr/bin/env bash
# StratumAsioServer load benchmark: starts minimal StratumAsioServer (same class as P2POOL_STRATUM_ASIO=1 pool path),
# runs tests/stratum_load_test.py, writes benchmark_result.txt.
#
# Environment:
#   P2POOL_CC_BIN     Path to p2pool-cc (default: ../build/p2pool-cc from script location)
#   BENCHMARK_RESULT  Output file (default: ../benchmark_result.txt)
#   STRATUM_BENCH_PORT  TCP port (default: 19338)
#   BENCHMARK_CLIENTS  (default: 100)
#   BENCHMARK_DURATION (default: 60)
#   BENCHMARK_POOL_CMD  If set, this command is run instead of --stratum-asio-test (e.g. full pool with
#                       P2POOL_STRATUM_ASIO=1); must listen on STRATUM_BENCH_PORT for Stratum.
#   BENCHMARK_PY_EXTRA    Extra args to stratum_load_test.py (e.g. --fail-if-p95-ms 100)
#
# Matrix (manual stability sweep):
#   for n in 100 500 1000; do BENCHMARK_CLIENTS=$n BENCHMARK_DURATION=60 ./scripts/benchmark_stratum.sh; done

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BIN="${P2POOL_CC_BIN:-$ROOT/build/p2pool-cc}"
OUT="${BENCHMARK_RESULT:-$ROOT/benchmark_result.txt}"
PORT="${STRATUM_BENCH_PORT:-19338}"
CLIENTS="${BENCHMARK_CLIENTS:-100}"
DURATION="${BENCHMARK_DURATION:-60}"

mkdir -p "$(dirname "$OUT")"
: >"$OUT"

log() { echo "$@" | tee -a "$OUT"; }

{
  log "=== benchmark_stratum.sh $(date -Iseconds) ==="
  log "ROOT=$ROOT"
  log "BIN=$BIN PORT=$PORT CLIENTS=$CLIENTS DURATION=${DURATION}s"
  if [[ -n "${BENCHMARK_POOL_CMD:-}" ]]; then
    log "Using BENCHMARK_POOL_CMD (full pool / custom listener)"
  else
    log "Using built-in --stratum-asio-test (StratumAsioServer + noop submit; no RPC)"
  fi
} 

if [[ ! -x "$BIN" ]] && [[ -f "$BIN" ]]; then
  chmod +x "$BIN" 2>/dev/null || true
fi
if [[ ! -f "$BIN" ]]; then
  log "ERROR: binary not found: $BIN (build first or set P2POOL_CC_BIN)"
  exit 1
fi

cleanup() {
  if [[ -n "${POOL_PID:-}" ]]; then
    kill "$POOL_PID" 2>/dev/null || true
    wait "$POOL_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

if [[ -n "${BENCHMARK_POOL_CMD:-}" ]]; then
  # shellcheck disable=SC2086
  eval "$BENCHMARK_POOL_CMD" >>"$OUT" 2>&1 &
  POOL_PID=$!
else
  "$BIN" --stratum-asio-test --stratum-asio-test-port "$PORT" >>"$OUT" 2>&1 &
  POOL_PID=$!
fi

sleep "${BENCHMARK_STARTUP_DELAY:-0.5}"

set +e
# shellcheck disable=SC2086
python3 "$ROOT/tests/stratum_load_test.py" \
  --host 127.0.0.1 \
  --port "$PORT" \
  --clients "$CLIENTS" \
  --duration "$DURATION" \
  --vardiff-check \
  --submit-interval-min "${BENCHMARK_SUBMIT_IMIN:-0.0}" \
  --submit-interval-max "${BENCHMARK_SUBMIT_IMAX:-0.0}" \
  ${BENCHMARK_PY_EXTRA:-} \
  2>&1 | tee -a "$OUT"
PY_RC=${PIPESTATUS[0]}
set -e

log "python exit=$PY_RC"
log "Full log: $OUT"
log ""
log "Notes:"
log "  - Default mode uses StratumAsioServer (same class as P2POOL_STRATUM_ASIO=1) with noop submit — measures I/O + JSON + worker_pool path."
log "  - For apples-to-apples vs legacy StratumServer, run the same stratum_load_test.py against a full node with ASIO on/off (split ports)."
log '  - Stability sweep: for n in 100 500 1000; do BENCHMARK_CLIENTS=$n BENCHMARK_DURATION=60 ./scripts/benchmark_stratum.sh; done'
log "  - p95 gate: add to python args, e.g.  ...  --fail-if-p95-ms 100"
log "  - Vardiff ramp needs accepted shares; use a real pool or tune env (see tests/stratum_load_test.py --vardiff-check)."

exit "$PY_RC"
