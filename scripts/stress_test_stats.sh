#!/usr/bin/env bash
set -euo pipefail

URL="${1:-http://127.0.0.1:9338/bch/stats}"
PARALLEL="${2:-10}"
ROUNDS="${3:-1}"
OUT_DIR="${4:-/tmp}"
PHASE_SLEEP_SEC="${5:-300}"

if ! command -v curl >/dev/null 2>&1; then
  echo "curl is required" >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required" >&2
  exit 1
fi

ts="$(date +%Y%m%d_%H%M%S)"
cold_file="${OUT_DIR}/stress_stats_cold_${ts}.txt"
warm_file="${OUT_DIR}/stress_stats_warm_${ts}.txt"

echo "# stress /stats"
echo "# url=${URL} parallel=${PARALLEL} rounds=${ROUNDS} phase_sleep_sec=${PHASE_SLEEP_SEC}"

run_phase() {
  local phase="$1"
  local out_file="$2"
  for round in $(seq 1 "${ROUNDS}"); do
    for i in $(seq 1 "${PARALLEL}"); do
      (
        curl -sS -o /dev/null --max-time 60 -w "%{time_starttransfer}\n" "${URL}" || echo "60.000000"
      ) &
    done
    wait
  done > "${out_file}"
  python3 - "${phase}" "${out_file}" <<'PY'
import math
import statistics
import sys

phase = sys.argv[1]
path = sys.argv[2]
vals = []
with open(path, "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        try:
            vals.append(float(line))
        except ValueError:
            pass

if not vals:
    print(f"[{phase}] No samples collected")
    sys.exit(1)

vals.sort()
n = len(vals)
def pct(p: float) -> float:
    if n == 1:
        return vals[0]
    k = (n - 1) * p
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return vals[int(k)]
    return vals[lo] + (vals[hi] - vals[lo]) * (k - lo)

print(f"[{phase}] samples={n}")
print(f"[{phase}] min={vals[0]:.6f}s")
print(f"[{phase}] max={vals[-1]:.6f}s")
print(f"[{phase}] avg={statistics.fmean(vals):.6f}s")
print(f"[{phase}] p95={pct(0.95):.6f}s")
print(f"[{phase}] p99={pct(0.99):.6f}s")
print(f"[{phase}] raw_file={path}")
PY
}

run_phase "cold" "${cold_file}"
echo "# waiting ${PHASE_SLEEP_SEC}s before warm phase..."
sleep "${PHASE_SLEEP_SEC}"
run_phase "warm" "${warm_file}"
