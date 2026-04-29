# p2pool-cc Operational Guide (Mainnet)

This runbook describes day-to-day operation for `p2pool-cc` services.

## Default mode: Stratum + Web on one port

By default, each pool process can serve both Stratum and HTTP UI endpoints on the same TCP port (Python p2pool style).

- Stratum: `stratum+tcp://HOST:PORT`
- Web UI / API: `http://HOST:PORT/`, `http://HOST:PORT/stats`

## Split-port mode (recommended under heavy web load)

Set `web_port` different from `stratum_port` in `config/*.conf` (or via CLI args) to isolate mining traffic from UI/API traffic.

## Build and restart

```bash
cd /root/p2pool/p2pool-cc/build
cmake .. -DCMAKE_BUILD_TYPE=Release
cmake --build . -j"$(nproc)"
ctest --output-on-failure
```

If you run systemd units:

```bash
sudo systemctl restart p2pool-cc-btc.service p2pool-cc-ltc.service p2pool-cc-bch.service
```

## Health checks

- Stats endpoint: `curl -s http://127.0.0.1:<web_or_pool_port>/stats`
- Stratum smoke test: `python3 -u scripts/stratum_smoke_test.py`
- Optional mining smoke: `SMOKE_MINING_SECS=15 scripts/mining_smoke_all.sh`

## Common environment settings

- `P2POOL_HTTP_ROOT=/prefix` (behind reverse proxy)
- `P2POOL_VARDIFF=0|1`
- `P2POOL_STRATUM_ASIO=1` (enable async Stratum server)
- `P2POOL_MAX_COINBASE_OUTPUTS=<N>` (limit coinbase outputs)

Fees:

- `P2POOL_OPERATOR_FEE_PCT`, `P2POOL_OPERATOR_ADDRESS`
- `P2POOL_DEV_FEE_PCT`, `P2POOL_DEV_FEE_ADDRESS`

If you need sharechain compatibility across several nodes, keep fee settings consistent across those nodes.

## Monitoring checklist

1. `stratum_connections` and `stratum_authorized_sessions` grow under miner traffic.
2. `p2p_peers_out` / `p2p_peers_in` are non-zero and stable.
3. `best_share_hash` changes over time.
4. `recent_shares_1h_count` is non-zero during active mining.
5. `daemon_synced=true` for the connected full node.
