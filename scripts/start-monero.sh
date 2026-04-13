#!/bin/bash
# Start Monero P2Pool + web info page
# Usage: ./start-monero.sh
# Requires: monerod (synced, --zmq-pub tcp://127.0.0.1:18083), p2pool binary

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CONFIG_DIR="$ROOT/config"
RUN_DIR="$ROOT/run"
MONERO_WEB_PORT=9363
MONERO_STRATUM=3333
mkdir -p "$RUN_DIR"

# Read monero.conf
WALLET=""
HOST="127.0.0.1"
MINI=""
[[ -f "$CONFIG_DIR/monero.conf" ]] && while IFS= read -r line; do
  [[ "$line" =~ ^[[:space:]]*# ]] && continue
  key="${line%%=*}"; key="${key// /}"
  val="${line#*=}"; val="${val#"${val%%[![:space:]]*}"}"
  case "$key" in
    wallet) WALLET="$val" ;;
    host)   HOST="$val" ;;
    mini)   [[ "$val" =~ ^[1yYtT] ]] && MINI="--mini" ;;
  esac
done < "$CONFIG_DIR/monero.conf"

[[ -z "$WALLET" || "$WALLET" = "YOUR_XMR_WALLET_ADDRESS" ]] && {
  echo "monero: set wallet=YOUR_XMR_ADDRESS in $CONFIG_DIR/monero.conf" >&2
  exit 1
}

# Find p2pool binary (Monero SChernykh)
P2POOL_BIN=""
for d in "$ROOT/monero-p2pool/build" "$ROOT/../monero-p2pool/build" "/usr/local/bin" "/usr/bin"; do
  [[ -x "$d/p2pool" ]] && { P2POOL_BIN="$d/p2pool"; break; }
done
[[ -z "$P2POOL_BIN" ]] && which p2pool >/dev/null 2>&1 && P2POOL_BIN="$(which p2pool)"
[[ -z "$P2POOL_BIN" ]] && {
  echo "monero: p2pool binary not found. Build: git clone --recursive https://github.com/SChernykh/p2pool && cd p2pool && mkdir build && cd build && cmake .. && make" >&2
  exit 1
}

# Start web server for Monero info page
WEB_PID="$RUN_DIR/monero-web.pid"
if [[ -f "$WEB_PID" ]]; then
  old=$(cat "$WEB_PID")
  kill -0 "$old" 2>/dev/null || rm -f "$WEB_PID"
fi
if [[ ! -f "$WEB_PID" ]]; then
  cd "$CONFIG_DIR/monero" && python3 -m http.server "$MONERO_WEB_PORT" --bind 0.0.0.0 </dev/null >/dev/null 2>&1 &
  echo $! > "$WEB_PID"
  echo "Monero web info on http://0.0.0.0:$MONERO_WEB_PORT"
fi

# Start p2pool
P2POOL_PID="$RUN_DIR/p2pool-xmr.pid"
if [[ -f "$P2POOL_PID" ]]; then
  old=$(cat "$P2POOL_PID")
  if kill -0 "$old" 2>/dev/null; then
    echo "Monero p2pool already running (PID $old)"
    exit 0
  fi
fi
nohup "$P2POOL_BIN" --host "$HOST" --wallet "$WALLET" $MINI >> "$RUN_DIR/p2pool-xmr.log" 2>&1 &
echo $! > "$P2POOL_PID"
echo "Monero p2pool started (PID $(cat $P2POOL_PID)). Stratum: $MONERO_STRATUM"
