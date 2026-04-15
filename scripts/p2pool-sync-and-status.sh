#!/bin/bash
# Проверяет синхронизацию нод (bitcoind, litecoind и т.д.) и при достижении синка
# запускает соответствующий p2pool-cc. Обновляет /var/www/html/p2pool-servers.json
# с полями status (ok/fail) и node_syncing (true/false) для отображения на главной.
# Запуск по крону каждые 5 мин: */5 * * * * /root/p2pool/p2pool-cc/scripts/p2pool-sync-and-status.sh

set -e
DIR="$(cd "$(dirname "$0")/.." && pwd)"
CONFIG_DIR="$DIR/config"
# Чтобы из крона находились *-cli (bitcoin-cli, litecoin-cli, dash-cli, digibyte-cli)
export PATH="/root/nodes-src/bitcoin/build/bin:/root/nodes-src/litecoin/src:/root/nodes-src/dash/src:/root/nodes-src/bitcoin-cash-node/build/src:/root/nodes-src/digibyte/src:${PATH:-/usr/bin:/bin}"
WWW_JSON="/var/www/html/p2pool-servers.json"
HOST="${P2POOL_STATUS_HOST:-127.0.0.1}"

# Читает rpc_user и rpc_password из config/<net>.conf
read_rpc_creds() {
  local net="$1"
  local c="$CONFIG_DIR/${net}.conf"
  local user="" pass=""
  [[ -f "$c" ]] || return 1
  while IFS= read -r line; do
    line="${line%%#*}"
    line="${line// /}"
    [[ -z "$line" || "$line" != *=* ]] && continue
    key="${line%%=*}"; val="${line#*=}"
    [[ "$key" == "rpc_user" ]] && user="$val"
    [[ "$key" == "rpc_password" ]] && pass="$val"
  done < "$c"
  echo "$user $pass"
}

# Получить verificationprogress (0..1) из getblockchaininfo по RPC
get_sync_progress() {
  local cli="$1" rpc_port="${2:-}" rpc_user="$3" rpc_password="$4" extra_args="${5:-}"
  local json
  if [[ -z "$rpc_user" || -z "$rpc_password" ]]; then
    json=$($cli $extra_args getblockchaininfo 2>/dev/null) || return 1
  else
    json=$($cli $extra_args -rpcuser="$rpc_user" -rpcpassword="$rpc_password" ${rpc_port:+-rpcport=$rpc_port} getblockchaininfo 2>/dev/null) || return 1
  fi
  echo "$json" | sed -n 's/.*"verificationprogress"[[:space:]]*:[[:space:]]*\([0-9.]*\).*/\1/p'
}

# Получить прогресс синхронизации из логов ноды. Не зависит от RPC-логина.
# Форматы: progress=0.48 (bitcoind, litecoind, dashd, bitcoincash) или "blocks... 30%" / "Loading blocks... 90%" (digibyted).
# Аргумент: имя systemd-сервиса. Выводит целый 0–100 или пусто.
get_sync_progress_from_log() {
  local svc="$1"
  local log
  log=$(journalctl -u "$svc" -n 300 --no-pager -o cat 2>/dev/null)
  # Bitcoin-подобные: progress=0.489
  local line
  line=$(echo "$log" | grep -oE 'progress=[0-9.]+' | tail -1)
  if [[ -n "$line" ]]; then
    local p="${line#progress=}"
    awk -v v="$p" 'BEGIN{printf "%.0f", v*100}' 2>/dev/null
    return
  fi
  # DigiByte: "Processing blocks... 30%" или "Loading blocks... 90%"
  line=$(echo "$log" | grep -oE '[0-9]+%' | tail -1)
  if [[ -n "$line" ]]; then
    echo "${line%%%}"
  fi
}

# Проверка синхронизации через getblockchaininfo (verificationprogress >= 0.999, не initialblockdownload)
# Возвращает 0 если нода синхронизирована, иначе 1
is_node_synced() {
  local cli="$1"
  local rpc_port="${2:-}"
  local rpc_user="$3"
  local rpc_password="$4"
  local extra_args="${5:-}"
  local json
  if [[ -z "$rpc_user" || -z "$rpc_password" ]]; then
    json=$($cli $extra_args getblockchaininfo 2>/dev/null) || return 1
  else
    json=$($cli $extra_args -rpcuser="$rpc_user" -rpcpassword="$rpc_password" ${rpc_port:+-rpcport=$rpc_port} getblockchaininfo 2>/dev/null) || return 1
  fi
  local vp=$(echo "$json" | sed -n 's/.*"verificationprogress"[[:space:]]*:[[:space:]]*\([0-9.]*\).*/\1/p')
  local ibd=$(echo "$json" | sed -n 's/.*"initialblockdownload"[[:space:]]*:[[:space:]]*\(true\|false\).*/\1/p')
  [[ -z "$vp" ]] && return 1
  # Synced: progress >= 0.999 and not in initial block download
  awk -v v="$vp" 'BEGIN{exit!(v>=0.999)}' 2>/dev/null || return 1
  [[ "$ibd" == "true" ]] && return 1
  return 0
}

# Проверка, отвечает ли пул на порту (HTTP)
pool_port_ok() {
  local port="$1"
  curl -s -o /dev/null -w "%{http_code}" --connect-timeout 2 "http://${HOST}:${port}/" 2>/dev/null | grep -q '200\|301\|302' && return 0
  return 1
}

# Запуск сервиса systemd если не активен
ensure_service() {
  local svc="$1"
  systemctl is-active --quiet "$svc" 2>/dev/null && return 0
  systemctl start "$svc" 2>/dev/null && echo "Started $svc" || true
}

# --- Сети: service | config_net | cli_bin | rpc_port | stratum_port | node_systemd_service
# node_systemd_service — для чтения progress= из journalctl (логи ноды)
NET_BTC="p2pool-cc-btc|bitcoin|bitcoin-cli|8332|9334|bitcoind"
NET_LTC="p2pool-cc-ltc|litecoin|litecoin-cli|9332|9327|litecoind"
NET_BCH="p2pool-cc-bch|bitcoincash|bitcoin-cli|8432|9338|bitcoincash"
NET_DASH="p2pool-cc-dash|dash|dash-cli|9998|7903|dashd"
NET_DGB="p2pool-cc-dgb|digibyte|digibyte-cli|14022|5027|digibyted"

check_and_start() {
  local service net cli rpc_port stratum_port node_svc
  IFS='|' read -r service net cli rpc_port stratum_port node_svc <<< "$1"
  local creds
  creds=$(read_rpc_creds "$net") || { echo "No config for $net" >&2; echo "syncing"; return 0; }
  read -r rpc_user rpc_password <<< "$creds"
  local extra=""
  [[ "$net" == "bitcoincash" ]] && extra="-datadir=${HOME:-/root}/.bitcoincash"
  if is_node_synced "$cli" "$rpc_port" "$rpc_user" "$rpc_password" "$extra"; then
    ensure_service "$service"
    echo "synced"
  else
    echo "syncing"
  fi
}

# Собираем статусы: для каждой сети проверяем синк, процент (RPC или из логов) и пул
declare -A NODE_SYNC
declare -A POOL_OK
declare -A SYNC_PERCENT

for row in "$NET_BTC" "$NET_LTC" "$NET_BCH" "$NET_DASH" "$NET_DGB"; do
  IFS='|' read -r service net cli rpc_port stratum_port node_svc <<< "$row"
  NODE_SYNC[$stratum_port]="true"
  POOL_OK[$stratum_port]="fail"
  SYNC_PERCENT[$stratum_port]=""
  # Процент: сначала RPC, если пусто — из логов ноды (progress= в UpdateTip), не зависит от RPC-логина
  if command -v "$cli" &>/dev/null || command -v "bitcoin-cli" &>/dev/null; then
    creds=$(read_rpc_creds "$net") || true
    read -r rpc_user rpc_password <<< "$creds"
    extra=""
    [[ "$net" == "bitcoincash" ]] && extra="-datadir=${HOME:-/root}/.bitcoincash"
    vp=$(get_sync_progress "$cli" "$rpc_port" "$rpc_user" "$rpc_password" "$extra" 2>/dev/null) || true
    if [[ -n "$vp" ]]; then
      pct=$(awk -v v="$vp" 'BEGIN{printf "%.0f", v*100}')
      [[ -n "$pct" ]] && SYNC_PERCENT[$stratum_port]="$pct"
    fi
  fi
  if [[ -z "${SYNC_PERCENT[$stratum_port]}" && -n "$node_svc" ]]; then
    pct=$(get_sync_progress_from_log "$node_svc" 2>/dev/null)
    [[ -n "$pct" ]] && SYNC_PERCENT[$stratum_port]="$pct"
  fi
  if command -v "$cli" &>/dev/null || command -v "bitcoin-cli" &>/dev/null; then
    sync_status=$(check_and_start "$row" 2>/dev/null) || true
    [[ "$sync_status" == "synced" ]] && NODE_SYNC[$stratum_port]="false"
  fi
  pool_port_ok "$stratum_port" && POOL_OK[$stratum_port]="ok"
done

# DASH всегда запускаем (оставляем включённым по требованию)
ensure_service "p2pool-cc-dash" 2>/dev/null || true
pool_port_ok "7903" && POOL_OK[7903]="ok" || POOL_OK[7903]="fail"
# Если даш-нода не синхронизирована — помечаем node_syncing; процент из логов если RPC не дал
if [[ -z "${SYNC_PERCENT[7903]}" ]]; then
  pct=$(get_sync_progress_from_log "dashd" 2>/dev/null)
  [[ -n "$pct" ]] && SYNC_PERCENT[7903]="$pct"
fi
if command -v dash-cli &>/dev/null; then
  creds=$(read_rpc_creds "dash") || true
  read -r rpc_user rpc_password <<< "$creds"
  vp=$(get_sync_progress "dash-cli" "9998" "$rpc_user" "$rpc_password" "" 2>/dev/null) || true
  [[ -n "$vp" ]] && SYNC_PERCENT[7903]=$(awk -v v="$vp" 'BEGIN{printf "%.0f", v*100}')
  if ! is_node_synced "dash-cli" "9998" "$rpc_user" "$rpc_password" "" 2>/dev/null; then
    NODE_SYNC[7903]="true"
  else
    NODE_SYNC[7903]="false"
  fi
fi

# Формируем JSON для главной (канонические порты: 9334, 9327, 7903, 9338, 5027)
OUT="{\"updated\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\",\"host\":\"$HOST\",\"pools\":["
first=1
for port in 9334 9327 7903 9338 5027; do
  case "$port" in
    9334) name="BTC"; network="bitcoin" ;;
    9327) name="LTC"; network="litecoin" ;;
    7903) name="DASH"; network="dash" ;;
    9338) name="BCH"; network="bitcoincash" ;;
    5027) name="DGB"; network="digibyte" ;;
    *) continue ;;
  esac
  status="${POOL_OK[$port]:-fail}"
  node_syncing="${NODE_SYNC[$port]:-true}"
  sync_pct="${SYNC_PERCENT[$port]:-}"
  if [[ -n "$sync_pct" ]]; then
    sync_json=",\"sync_percent\":$sync_pct"
  else
    sync_json=""
  fi
  [[ $first -eq 0 ]] && OUT+=","
  OUT+="{\"port\":$port,\"name\":\"$name\",\"network\":\"$network\",\"status\":\"$status\",\"node_syncing\":$node_syncing${sync_json}}"
  first=0
done
OUT+="]}"

echo "$OUT" > "$WWW_JSON.tmp" && mv "$WWW_JSON.tmp" "$WWW_JSON"
echo "Updated $WWW_JSON"
