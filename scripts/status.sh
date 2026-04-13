#!/bin/bash
# Show sync status and ETA for all p2pool networks
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUN_DIR="$ROOT/run"
CONFIG_DIR="$ROOT/config"

echo "=========================================="
echo "  p2pool-cc · Sync status & ETA"
echo "=========================================="
echo ""

# --- LTC ---
ltc_blocks=$(timeout 2 curl -s -u "dsa11231da:12331ew12da" http://127.0.0.1:9332/ -d '{"jsonrpc":"1.0","method":"getblockchaininfo","params":[]}' 2>/dev/null | python3 -c "import sys,json; d=json.load(sys.stdin).get('result',{}); print(d.get('blocks',0), d.get('verificationprogress',0)*100)" 2>/dev/null)
if [[ -n "$ltc_blocks" ]]; then
  read ltc_b ltc_p <<< "$ltc_blocks"
  echo "▸ LTC (Litecoin)"
  echo "  Node:      blocks=$ltc_b, progress=${ltc_p}%"
  [[ $(curl -s "http://127.0.0.1:9327/stats" 2>/dev/null | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('block_height',0))" 2>/dev/null) -gt 0 ]] && echo "  p2pool:    ✓ WORKING" || echo "  p2pool:    waiting"
else
  echo "▸ LTC: litecoind not reachable"
fi
echo ""

# --- BTC ---
btc_last=$(tail -1 /root/.bitcoin/debug.log 2>/dev/null | grep -oE "height=[0-9]+|progress=[0-9.]+" | tr '\n' ' ')
if [[ -n "$btc_last" ]]; then
  btc_h=$(echo "$btc_last" | grep -oE "height=[0-9]+" | cut -d= -f2)
  btc_p=$(echo "$btc_last" | grep -oE "progress=[0-9.]+" | cut -d= -f2)
  btc_pct=$(echo "$btc_p * 100" | bc 2>/dev/null || echo "0")
  echo "▸ BTC (Bitcoin)"
  echo "  Node:      blocks=$btc_h, progress=${btc_pct}%"
  remaining=$((936000 - btc_h))
  [[ $remaining -lt 0 ]] && remaining=0
  # Rough ETA: ~17% left, typically 6–15 h on SSD
  echo "  p2pool:    waiting for node (block 0)"
  echo "  ETA:       ~$remaining blocks left, ~6–15 h (SSD)"
else
  echo "▸ BTC: bitcoind log not found"
fi
echo ""

# --- DGB ---
dgb_err=$(timeout 2 curl -s -u "GvyJTGFVCFFFFT7YGDdsadwaf:GTIYuoUYGHOGH087324ASSfdssd" http://127.0.0.1:14023/ -d '{"jsonrpc":"1.0","method":"getblockcount","params":[]}' 2>/dev/null | python3 -c "import sys,json; d=json.load(sys.stdin); e=d.get('error',{}); print(e.get('message','') if e else '')" 2>/dev/null)
echo "▸ DGB (DigiByte)"
if [[ "$dgb_err" =~ "Loading" ]]; then
  echo "  Node:      Loading block index... (early stage)"
  echo "  p2pool:    waiting"
  echo "  ETA:       digibyted sync ~1–2 days"
elif [[ -n "$dgb_err" ]]; then
  echo "  Node:      $dgb_err"
else
  dgb_b=$(timeout 2 curl -s -u "GvyJTGFVCFFFFT7YGDdsadwaf:GTIYuoUYGHOGH087324ASSfdssd" http://127.0.0.1:14023/ -d '{"jsonrpc":"1.0","method":"getblockchaininfo","params":[]}' 2>/dev/null | python3 -c "import sys,json; d=json.load(sys.stdin).get('result',{}); print(d.get('blocks',0), d.get('verificationprogress',0)*100)" 2>/dev/null)
  [[ -n "$dgb_b" ]] && echo "  Node:      $dgb_b"
fi
echo ""

# --- BCH ---
bch=$(timeout 2 curl -s -u "dsa11231da:f4887393920b0e5a0455cceca205d79a" http://127.0.0.1:8432/ -d '{"jsonrpc":"1.0","method":"getblockchaininfo","params":[]}' 2>/dev/null)
echo "▸ BCH (Bitcoin Cash)"
if [[ "$bch" =~ "blocks" ]]; then
  bch_b=$(echo "$bch" | python3 -c "import sys,json; d=json.load(sys.stdin).get('result',{}); b=d.get('blocks',0); p=round(d.get('verificationprogress',0)*100,1); print(f'{b} ({p}%)')" 2>/dev/null)
  echo "  Node:      blocks=$bch_b — syncing"
  [[ -f $RUN_DIR/p2pool-bitcoincash.pid ]] && kill -0 $(cat $RUN_DIR/p2pool-bitcoincash.pid) 2>/dev/null && echo "  p2pool:    ✓ running" || echo "  p2pool:    started (waiting sync)"
else
  echo "  Node:      not reachable"
  echo "  p2pool:    $( [[ -f $RUN_DIR/p2pool-bitcoincash.pid ]] && echo 'started' || echo 'not started' )"
fi
echo ""

# --- XMR ---
xmr=$(timeout 2 curl -s http://127.0.0.1:18081/get_info 2>/dev/null)
echo "▸ XMR (Monero)"
if [[ "$xmr" =~ "height" ]]; then
  xmr_h=$(echo "$xmr" | python3 -c "import sys,json; d=json.load(sys.stdin); h=d.get('height',0); t=d.get('target_height',0); p=round(100*h/t,1) if t else 0; print(h,t,p)" 2>/dev/null)
  read h t p <<< "$xmr_h"
  echo "  Node:      height=$h / $t ($p%) — syncing"
  [[ -f $RUN_DIR/p2pool-xmr.pid ]] && kill -0 $(cat $RUN_DIR/p2pool-xmr.pid) 2>/dev/null && echo "  p2pool:    ✓ running" || echo "  p2pool:    not started (set wallet in config/monero.conf)"
  echo "  ETA:       monerod ~1–2 days, then p2pool +5–10 min"
else
  echo "  Node:      monerod not running"
  echo "  p2pool:    not started"
  echo "  ETA:       ./scripts/start-monerod.sh to start"
fi
echo ""
echo "=========================================="
