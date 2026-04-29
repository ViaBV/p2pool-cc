#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT_DIR/build/p2pool-cc"
OUT_DIR="$ROOT_DIR/dist"
STAMP="$(date +%Y%m%d-%H%M%S)"
PKG_NAME="p2pool-cc-<SERVER_PUBLIC_IP_B>-${STAMP}"
STAGE="$OUT_DIR/$PKG_NAME"
ARCHIVE="$OUT_DIR/${PKG_NAME}.tar.gz"

if [[ ! -x "$BIN" ]]; then
  echo "ERROR: binary not found: $BIN" >&2
  echo "Build first: cd \"$ROOT_DIR/build\" && make -j4" >&2
  exit 1
fi

mkdir -p "$STAGE" "$OUT_DIR"
mkdir -p "$STAGE/bin" "$STAGE/config" "$STAGE/web/classic" "$STAGE/systemd" "$STAGE/docs"

cp "$BIN" "$STAGE/bin/p2pool-cc"
cp "$ROOT_DIR/run-pool.sh" "$STAGE/run-pool.sh"
cp "$ROOT_DIR/start-all.sh" "$STAGE/start-all.sh"
cp "$ROOT_DIR/config/"*.conf "$STAGE/config/"
cp "$ROOT_DIR/web/classic/"*.html "$STAGE/web/classic/"
cp "$ROOT_DIR/docs/AI_DEPLOY_<SERVER_PUBLIC_IP_B>.md" "$STAGE/docs/"

cat > "$STAGE/systemd/p2pool-cc@.service" <<'EOF'
[Unit]
Description=p2pool-cc %i (Stratum/Web + P2P)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/p2pool-cc
ExecStart=/opt/p2pool-cc/run-pool.sh %i
Restart=always
RestartSec=5
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

cat > "$STAGE/systemd/ENABLE_EXAMPLE.txt" <<'EOF'
# Install template unit
cp /opt/p2pool-cc/systemd/p2pool-cc@.service /etc/systemd/system/
systemctl daemon-reload

# Enable/start pools
systemctl enable --now p2pool-cc@bitcoin.service
systemctl enable --now p2pool-cc@litecoin.service
systemctl enable --now p2pool-cc@digibyte.service
systemctl enable --now p2pool-cc@dash.service
systemctl enable --now p2pool-cc@bitcoincash.service
EOF

tar -C "$OUT_DIR" -czf "$ARCHIVE" "$PKG_NAME"
sha256sum "$ARCHIVE" > "${ARCHIVE}.sha256"

echo "Archive ready:"
echo "  $ARCHIVE"
echo "Checksum:"
echo "  ${ARCHIVE}.sha256"
