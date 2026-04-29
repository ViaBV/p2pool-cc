#!/usr/bin/env bash
#
# Помощник поэтапной миграции на StratumAsioServer (P2POOL_STRATUM_ASIO=1).
# По умолчанию только проверки и печать команд (безопасно для продакшена).
#
# Использование:
#   ./scripts/migrate_to_asio.sh --help
#   OLD_STRATUM_PORT=7903 NEW_STRATUM_PORT=19338 NEW_WEB_PORT=19339 ./scripts/migrate_to_asio.sh
#
# Запуск второго инстанса (опционально, требует явного флага):
#   ./scripts/migrate_to_asio.sh --start-secondary --bin ./build/p2pool-cc --net dash -- ...
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

OLD_STRATUM_PORT="${OLD_STRATUM_PORT:-7903}"
NEW_STRATUM_PORT="${NEW_STRATUM_PORT:-19338}"
NEW_WEB_PORT="${NEW_WEB_PORT:-19339}"
CHECK_HOST="${CHECK_HOST:-127.0.0.1}"
START_SECONDARY=0
BIN=""
EXTRA_ARGS=()

usage() {
	cat <<'EOF'
migrate_to_asio.sh — проверки и шаблоны команд для миграции на P2POOL_STRATUM_ASIO=1.

Переменные окружения:
  OLD_STRATUM_PORT   порт legacy Stratum (по умолчанию 7903)
  NEW_STRATUM_PORT   пример нового Stratum (19338)
  NEW_WEB_PORT       пример Web (19339)
  CHECK_HOST         хост для nc/tcp проверки (127.0.0.1)

Флаги:
  --help             эта справка
  --start-secondary  запустить второй p2pool-cc в фоне (нужны --bin и аргументы после --)

Пример:
  OLD_STRATUM_PORT=9334 ./scripts/migrate_to_asio.sh
  ./scripts/migrate_to_asio.sh --start-secondary --bin ./build/p2pool-cc -- --net dash --p2p-port 18999 ...
EOF
	exit 0
}

while [[ $# -gt 0 ]]; do
	case "$1" in
	--help | -h) usage ;;
	--start-secondary) START_SECONDARY=1; shift ;;
	--bin)
		BIN="$2"
		shift 2
		;;
	--)
		shift
		EXTRA_ARGS=("$@")
		break
		;;
	*)
		EXTRA_ARGS+=("$1")
		shift
		;;
	esac
done

tcp_open() {
	local host="$1" port="$2"
	if command -v nc >/dev/null 2>&1; then
		nc -z -w2 "$host" "$port"
		return $?
	fi
	timeout 2 bash -c "echo >/dev/tcp/$host/$port" 2>/dev/null
}

echo "=== migrate_to_asio.sh (p2pool-cc Stratum Asio migration helper) ==="
echo "ROOT=$ROOT"
echo "Check host: $CHECK_HOST"
echo "Legacy Stratum port (expect listening): $OLD_STRATUM_PORT"
echo "New Asio Stratum / Web ports (example): $NEW_STRATUM_PORT / $NEW_WEB_PORT"
echo ""

if ! tcp_open "$CHECK_HOST" "$OLD_STRATUM_PORT"; then
	echo "WARNING: nothing accepted TCP on ${CHECK_HOST}:${OLD_STRATUM_PORT} (legacy pool may be down or other host)."
	echo "         Fix OLD_STRATUM_PORT / CHECK_HOST or start the primary instance."
else
	echo "OK: TCP connect to legacy Stratum ${CHECK_HOST}:${OLD_STRATUM_PORT}"
fi
echo ""

echo "--- Step 1: example second instance (Asio) ---"
echo "Requirements: same --net and RPC as primary; DIFFERENT --p2p-port, --stratum-port, --web-port."
echo ""
echo "  export P2POOL_STRATUM_ASIO=1"
echo "  ./build/p2pool-cc --net <NET> --stratum-port $NEW_STRATUM_PORT --web-port $NEW_WEB_PORT \\"
echo "    --p2p-port <UNIQUE_P2P> --rpc-host ... --rpc-user ... --rpc-password ... \\"
echo "    --address ... [other flags]"
echo ""
echo "Verify: curl -sS \"http://${CHECK_HOST}:${NEW_WEB_PORT}/stats\" | head -c 200"
echo ""

echo "--- Step 2: nginx stream (balance miners between legacy and Asio) ---"
echo "Place inside http { } sibling: stream { ... } (or include file). Replace upstream IPs/ports."
cat <<NGX
stream {
    upstream stratum_migrate {
        least_conn;
        server ${CHECK_HOST}:${OLD_STRATUM_PORT} weight=3 max_fails=3 fail_timeout=30s;
        server ${CHECK_HOST}:${NEW_STRATUM_PORT} weight=1 max_fails=3 fail_timeout=30s;
    }
    server {
        listen 7900;   # external Stratum port for miners during migration
        proxy_pass stratum_migrate;
        proxy_timeout 24h;
        proxy_connect_timeout 5s;
    }
}
NGX
echo ""
echo "Reload: sudo nginx -t && sudo systemctl reload nginx"
echo ""

echo "--- Step 3–4: shift miners & monitor ---"
echo "  - Point rigs to stratum+tcp://POOL:7900 (example) or gradually increase weight on NEW upstream."
echo "  - Monitor:"
echo "      curl -sS \"http://${CHECK_HOST}:${NEW_WEB_PORT}/stats\" | jq .  # if jq installed"
echo "      pidstat -r -u -p \$(pidof p2pool-cc) 5"
echo "      ss -tan | grep -E ':${OLD_STRATUM_PORT}|:${NEW_STRATUM_PORT}' | wc -l"
echo "  - Load test (minimal Asio server, not full pool):"
echo "      BENCHMARK_CLIENTS=500 BENCHMARK_DURATION=30 STRATUM_BENCH_PORT=$NEW_STRATUM_PORT \\"
echo "        $ROOT/scripts/benchmark_stratum.sh"
echo ""

echo "--- Step 5: cutover ---"
echo "  When stable: single instance with P2POOL_STRATUM_ASIO=1, remove dual upstream, update DNS."
echo "  Full doc: $ROOT/docs/STRATUM_ASIO.md"
echo ""

if [[ "$START_SECONDARY" -eq 1 ]]; then
	if [[ -z "$BIN" || ! -f "$BIN" ]]; then
		echo "ERROR: --start-secondary requires existing --bin path to p2pool-cc"
		exit 1
	fi
	if [[ ${#EXTRA_ARGS[@]} -lt 2 ]]; then
		echo "ERROR: pass p2pool-cc arguments after -- , e.g.:"
		echo "  $0 --start-secondary --bin ./build/p2pool-cc -- --net dash --p2p-port 18999 ..."
		exit 1
	fi
	echo "Starting secondary (background) — stop with: kill <PID>"
	P2POOL_STRATUM_ASIO=1 "$BIN" "${EXTRA_ARGS[@]}" &
	SEC_PID=$!
	echo "Secondary p2pool-cc PID=$SEC_PID"
fi

exit 0
