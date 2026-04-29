#!/usr/bin/env bash
# Called by p2pool-healthcheck-all.sh after repeated /stats failures.
# Usage: p2pool-restart-guard.sh restart <unit.service> "reason string"
set -euo pipefail

if [[ "${1:-}" != "restart" || -z "${2:-}" ]]; then
    echo "usage: $0 restart <unit.service> [reason]" >&2
    exit 2
fi

unit=$2
reason=${3:-"(no reason)"}

# Optional: avoid restart storms (override with P2POOL_RESTART_GUARD_MIN_INTERVAL_SEC=0)
min_iv="${P2POOL_RESTART_GUARD_MIN_INTERVAL_SEC:-60}"
state_dir="${P2POOL_HEALTH_STATE_DIR:-/var/lib/p2pool-cc/health}"
mkdir -p "${state_dir}"
last_file="${state_dir}/${unit}.last_restart_epoch"

now=$(date +%s)
if [[ "$min_iv" != "0" && -f "$last_file" ]]; then
    last=$(tr -dc '0-9' <"$last_file" | head -c 12)
    last=${last:-0}
    delta=$((now - last))
    if ((delta >= 0 && delta < min_iv)); then
        logger -t p2pool-restart-guard "skip restart ${unit} cooldown=${min_iv}s elapsed=${delta}s reason=${reason}"
        exit 0
    fi
fi

logger -t p2pool-restart-guard "systemctl restart ${unit} reason=${reason}"
systemctl restart "${unit}"
echo "$now" >"${last_file}"
