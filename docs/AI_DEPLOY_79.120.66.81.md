# AI Deploy Runbook (<SERVER_PUBLIC_IP_B>)

This runbook is for fully automated deployment of p2pool-cc on server `<SERVER_PUBLIC_IP_B>` with IP-based configuration only.

## 1) Preconditions

- OS: Ubuntu/Debian with `systemd`.
- You have root shell.
- Full nodes are already installed and running locally:
  - `bitcoind` RPC `8332`
  - `litecoind` RPC `9332`
  - `digibyted` RPC `14023`
  - `dashd` RPC `9998`
  - `bitcoincashd` RPC `8432`
- Firewall allows inbound pool ports (stratum/web + p2p) you plan to expose.

## 2) Prune checks (mandatory)

For each daemon, run:

```bash
<coin>-cli getblockchaininfo
```

Rules:

- `initialblockdownload` must be `false`.
- If `pruned=true`, keep enough headroom:
  - recommended: `prune >= 20000` (MiB) for stable operation.
- Avoid aggressive prune values (tiny prune causes historical gaps and unstable behavior).
- Ensure local RPC access from p2pool host (`127.0.0.1` or server LAN IP).

## 3) Install archive

Assume archive name is `p2pool-cc-<SERVER_PUBLIC_IP_B>-<timestamp>.tar.gz`.

```bash
mkdir -p /opt
tar -C /opt -xzf p2pool-cc-<SERVER_PUBLIC_IP_B>-*.tar.gz
rm -rf /opt/p2pool-cc
mv /opt/p2pool-cc-<SERVER_PUBLIC_IP_B>-* /opt/p2pool-cc
chmod +x /opt/p2pool-cc/run-pool.sh
chmod +x /opt/p2pool-cc/bin/p2pool-cc
```

## 4) Verify config is IP-based only

- In all `/opt/p2pool-cc/config/*.conf`:
  - `public_ip=<SERVER_PUBLIC_IP_B>`
  - no domain dependency required
- Keep existing RPC credentials and payout addresses.

Quick check:

```bash
grep -R \"^public_ip=\" /opt/p2pool-cc/config/*.conf
```

## 5) Install systemd unit

```bash
cp /opt/p2pool-cc/systemd/p2pool-cc@.service /etc/systemd/system/
systemctl daemon-reload
```

Enable/start all pools:

```bash
systemctl enable --now p2pool-cc@bitcoin.service
systemctl enable --now p2pool-cc@litecoin.service
systemctl enable --now p2pool-cc@digibyte.service
systemctl enable --now p2pool-cc@dash.service
systemctl enable --now p2pool-cc@bitcoincash.service
```

## 6) Post-deploy validation

Service state:

```bash
systemctl is-active p2pool-cc@bitcoin p2pool-cc@litecoin p2pool-cc@digibyte p2pool-cc@dash p2pool-cc@bitcoincash
```

Stats endpoints:

```bash
curl -s http://127.0.0.1:9334/stats
curl -s http://127.0.0.1:9327/stats
curl -s http://127.0.0.1:5027/stats
curl -s http://127.0.0.1:7903/stats
curl -s http://127.0.0.1:9338/stats
```

Check:

- JSON valid for each port.
- `p2p_peers_in/out` not permanently stuck at zero on active networks.
- `recent_shares_1h_count` grows where peers exist.

## 7) Troubleshooting

- If `out=0` for long time:
  - verify daemon is synced;
  - verify outbound TCP is not filtered by provider/firewall;
  - restart only affected service:
    ```bash
    systemctl restart p2pool-cc@<net>.service
    ```
- If UI opens but no data:
  - validate `/stats` returns JSON (not HTML/error).
- If RPC failures appear:
  - re-check `rpc_user`, `rpc_password`, and daemon bind/rpcallowip settings.

## 8) One-command health snapshot

```bash
for p in 9334 9327 5027 7903 9338; do
  echo PORT:$p
  curl -s http://127.0.0.1:$p/stats | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d.get("network"),"in",d.get("p2p_peers_in"),"out",d.get("p2p_peers_out"),"shares",d.get("recent_shares_1h_count"))'
done
```

