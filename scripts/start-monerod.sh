#!/bin/bash
# Start monerod (Monero daemon) for p2pool
# Run once; monerod syncs in background. Use with: p2pool-cc start xmr

MONERO_DIR="${MONERO_DIR:-/root/.bitmonero}"
CONFIG="$MONERO_DIR/monerod.conf"

mkdir -p "$MONERO_DIR"
if [[ ! -f "$CONFIG" ]]; then
  cat > "$CONFIG" << 'EOF'
# Monero daemon for p2pool (ZMQ required)
zmq-pub=tcp://127.0.0.1:18083
out-peers=32
in-peers=64
add-priority-node=p2pmd.xmrvsbeast.com:18080
add-priority-node=nodes.hashvault.pro:18080
prune-blockchain=1
EOF
fi

if pgrep -x monerod >/dev/null; then
  echo "monerod already running"
  exit 0
fi

# Huge pages for performance
sysctl vm.nr_hugepages=3072 2>/dev/null || true

nohup monerod --config-file="$CONFIG" --detach >> "$MONERO_DIR/monerod.log" 2>&1
echo "monerod started (syncing in background). Check: curl http://127.0.0.1:18081/get_info"
