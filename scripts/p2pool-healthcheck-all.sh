#!/usr/bin/env bash
# Install: cp scripts/p2pool-healthcheck-all.sh /usr/local/bin/ && chmod +x /usr/local/bin/p2pool-healthcheck-all.sh
# Timer: p2pool-healthcheck-all.timer
#
# Env:
#   P2POOL_HEALTH_MAX_TIME — curl total timeout for /stats (default 10s)
#   P2POOL_HEALTH_RPC_CMD_BTC — if /stats fails but this succeeds, still restart pool; if this fails, skip restart (node down)
#   P2POOL_HEALTH_RPC_CMD_BCH — same for BCH (default empty = no RPC skip logic for BCH)
set -euo pipefail

STATE_DIR="${P2POOL_HEALTH_STATE_DIR:-/var/lib/p2pool-cc/health}"
FAIL_THRESHOLD="${P2POOL_HEALTH_FAIL_THRESHOLD:-3}"
CONNECT_TIMEOUT="${P2POOL_HEALTH_CONNECT_TIMEOUT:-2}"
MAX_TIME="${P2POOL_HEALTH_MAX_TIME:-10}"
GUARD="${P2POOL_RESTART_GUARD:-/usr/local/bin/p2pool-restart-guard.sh}"

mkdir -p "${STATE_DIR}"
LOCK_FILE="${STATE_DIR}/all.lock"
exec 9>"${LOCK_FILE}"
flock -x 9

# unit|url_name|url
TARGETS=(
  "p2pool-cc-btc.service|btc|http://127.0.0.1:19334/btc/stats"
  "p2pool-cc-ltc.service|ltc|http://127.0.0.1:19327/ltc/stats"
  "p2pool-cc-dash.service|dash|http://127.0.0.1:17903/dash/stats"
  "p2pool-cc-bch.service|bch|http://127.0.0.1:19338/bch/stats"
  "p2pool-cc-dgb.service|dgb|http://127.0.0.1:15027/dgb/stats"
)

rpc_probe_cmd_for_unit() {
  local unit="$1"
  case "${unit}" in
    *p2pool-cc-btc.service)
      echo "${P2POOL_HEALTH_RPC_CMD_BTC:-timeout 8 bitcoin-cli getblockchaininfo}"
      ;;
    *p2pool-cc-bch.service)
      echo "${P2POOL_HEALTH_RPC_CMD_BCH:-}"
      ;;
    *)
      echo ""
      ;;
  esac
}

for row in "${TARGETS[@]}"; do
  IFS='|' read -r unit key url <<< "${row}"
  fail_file="${STATE_DIR}/${key}.failcount"
  fail_count=0
  if [[ -f "${fail_file}" ]]; then
    fail_count="$(tr -dc '0-9' < "${fail_file}" | head -c 8)"
    [[ -n "${fail_count}" ]] || fail_count=0
  fi

  if curl -sS --connect-timeout "${CONNECT_TIMEOUT}" --max-time "${MAX_TIME}" "${url}" >/dev/null; then
    if (( fail_count != 0 )); then
      logger -t p2pool-health "recovered unit=${unit} url=${url} fail_count=${fail_count}"
    fi
    echo 0 > "${fail_file}"
    continue
  fi

  fail_count=$((fail_count + 1))
  echo "${fail_count}" > "${fail_file}"
  logger -t p2pool-health "failed unit=${unit} url=${url} fail_count=${fail_count}"

  if (( fail_count < FAIL_THRESHOLD )); then
    continue
  fi

  rpc_cmd="$(rpc_probe_cmd_for_unit "${unit}")"
  if [[ -n "${rpc_cmd}" ]]; then
    if ! bash -c "${rpc_cmd}" </dev/null >/dev/null 2>&1; then
      logger -t p2pool-health "daemon_rpc_down skip_pool_restart unit=${unit} url=${url} rpc_cmd=${rpc_cmd}"
      echo 0 > "${fail_file}"
      continue
    fi
  fi

  logger -t p2pool-health "threshold_reached restart unit=${unit} url=${url} fail_count=${fail_count}"
  if [[ -x "${GUARD}" ]]; then
    "${GUARD}" restart "${unit}" "healthcheck fail_count=${fail_count} url=${url}" || true
  else
    logger -t p2pool-health "guard_missing_exec=${GUARD} fallback systemctl restart ${unit}"
    systemctl restart "${unit}" || true
  fi
  echo 0 > "${fail_file}"
done

exit 0
