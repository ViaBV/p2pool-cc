#!/bin/bash
# Start p2pool-cc for the given network. Uses standard ports (Python p2pool) by default.
# Usage: run-pool.sh <bitcoin|litecoin|bitcoincash|digibyte|dash>
# Config: config/<net>.conf (rpc_user, rpc_password, address, optional: stratum_port, web_port, p2p_port, rpc_host, rpc_port,
#   fallback_address, public_ip, stratum_difficulty, vardiff_target, vardiff_min, vardiff_max, add_peer — можно несколько строк add_peer=HOST:PORT)
# Кластер / public_ip / P2POOL_PUBLIC_IP: см. config/CLUSTER.md (одинаковый public_ip на разных машинах ломает исходящий bootstrap «к себе»).
#
# Опциональные переменные окружения (см. operator/POOL_START_COMMANDS.txt):
#   P2POOL_MINING_LOG=/var/log/p2pool-mining.log  — лог accept/reject по шарам
#   P2POOL_EMA_MIN_INTERVAL_SEC=0.5               — нижняя граница интервала для оценки хешрейта (сек)
#   P2POOL_MIN_ACCEPTED_SHARE_INTERVAL_MS=        — мин. интервал между шарами для EMA (мс)

set -e
NET="${1:?Usage: run-pool.sh bitcoin|litecoin|bitcoincash|digibyte|dash [extra p2pool-cc args...]}"
shift || true
DIR="$(cd "$(dirname "$0")" && pwd)"
if [[ "$NET" == "dash_testnet" ]]; then
  echo "dash_testnet отключён (только mainnet). См. config/dash_testnet.conf.example при необходимости локальных тестов." >&2
  exit 1
fi
BIN="$DIR/build/p2pool-cc"
CONFIG="$DIR/config/${NET}.conf"

[[ -x "$BIN" ]] || { echo "Binary not found: $BIN (run: cd $DIR/build && make)" >&2; exit 1; }
[[ -f "$CONFIG" ]] || { echo "Config not found: $CONFIG" >&2; exit 1; }

rpc_user= rpc_password= address= fallback_address= rpc_host= rpc_port= stratum_port= web_port= p2p_port= public_ip= stratum_difficulty=
vardiff_target= vardiff_min= vardiff_max=
add_peers=()
while IFS= read -r line; do
  line="${line%%#*}"
  line="${line// /}"
  [[ -z "$line" ]] && continue
  if [[ "$line" == *=* ]]; then
    key="${line%%=*}"
    val="${line#*=}"
    case "$key" in
      rpc_user) rpc_user="$val" ;;
      rpc_password) rpc_password="$val" ;;
      address) address="$val" ;;
      fallback_address) fallback_address="$val" ;;
      rpc_host) rpc_host="$val" ;;
      rpc_port) rpc_port="$val" ;;
      stratum_port) stratum_port="$val" ;;
      web_port) web_port="$val" ;;
      p2p_port) p2p_port="$val" ;;
      public_ip) public_ip="$val" ;;
      stratum_difficulty) stratum_difficulty="$val" ;;
      vardiff_target) vardiff_target="$val" ;;
      vardiff_min) vardiff_min="$val" ;;
      vardiff_max) vardiff_max="$val" ;;
      add_peer) [[ -n "$val" ]] && add_peers+=("$val") ;;
    esac
  fi
done < "$CONFIG"

args=(--net "$NET" --address "$address")
[[ -n "$rpc_user" ]] && args+=(--rpc-user "$rpc_user")
[[ -n "$rpc_password" ]] && args+=(--rpc-password "$rpc_password")
[[ -n "$fallback_address" ]] && args+=(--fallback-address "$fallback_address")
[[ -n "$rpc_host" ]] && args+=(--rpc-host "$rpc_host")
[[ -n "$rpc_port" ]] && args+=(--rpc-port "$rpc_port")
# Use standard ports (from network_config.cpp) unless overridden in config
[[ -n "$stratum_port" ]] && args+=(--stratum-port "$stratum_port")
[[ -n "$web_port" ]] && args+=(--web-port "$web_port")
[[ -n "$p2p_port" ]] && args+=(--p2p-port "$p2p_port")
[[ -n "$stratum_difficulty" ]] && args+=(--stratum-difficulty "$stratum_difficulty")
# Только публичный IP ЭТОГО сервера (NAT/hairpin). Не копируйте один и тот же IP во все config/*.conf —
# иначе на других машинах перестанут устанавливаться исходящие к тому IP (см. config/CLUSTER.md).
[[ -n "$public_ip" ]] && export P2POOL_PUBLIC_IP="$public_ip"
[[ -n "$vardiff_target" ]] && export P2POOL_VARDIFF_TARGET="$vardiff_target"
[[ -n "$vardiff_min" ]] && export P2POOL_VARDIFF_MIN="$vardiff_min"
[[ -n "$vardiff_max" ]] && export P2POOL_VARDIFF_MAX="$vardiff_max"

for ap in "${add_peers[@]}"; do
  args+=(--add-peer "$ap")
done

# Extra CLI args (e.g. --stratum-port / --web-port from systemd) override config when passed last.
exec "$BIN" "${args[@]}" "$@"
