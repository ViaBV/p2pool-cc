# p2pool-cc vs Python p2pool-bch (jtoomim) — compatibility matrix

Reference Python network module: [bitcoincash.py](https://github.com/jtoomim/p2pool/blob/master/p2pool/networks/bitcoincash.py) in [jtoomim/p2pool](https://github.com/jtoomim/p2pool).

Values below for **p2pool-cc** come from `src/network_config.cpp` (`s_bitcoincash`) and runtime (`/debug/config` on a live node).

| Parameter | p2pool-cc (наш) | p2pool-bch (Python / jtoomim) | Совместимость |
|-----------|-----------------|-------------------------------|----------------|
| PREFIX (8-byte wire) | `ac9a8fda9a911bce` | Same constant in `bitcoincash.py` | OK if identical to deployed Python |
| IDENTIFIER (8-byte share ref) | `b826c0a51ddc2d2b` | Same constant in `bitcoincash.py` | OK if identical |
| PROTOCOL_VERSION (announced) | `3502` | Raised to ≥3500 after PaddingBugfixShare | OK (cc uses 3502) |
| MIN_PROTOCOL_VERSION (accepted inbound) | `1400` | Older peers may still connect to Python; cc accepts down to 1400 inbound | Verify with live peers |
| SHARE_PERIOD | `60` s | `60` | OK |
| TARGET_LOOKBEHIND | `200` | `200` | OK |
| SPREAD | `3` | `3` | OK |
| SEGWIT_ACTIVATION_VERSION | `0` (no segwit_data in share_info) | Not set for BCH | OK |
| share_type (NewShare) | `33` | `33` | OK |
| wire_format (packed share) | Varint type + varstr contents per Python | Same | OK if IDENTIFIER/PREFIX match and parsers agree |

## Operational checks

1. **HTTP (same host as Stratum):** `GET /debug/config` and `GET /debug/sharechain` — compare `identifier` and `best_share_hash` across nodes (`tools/compare_cc_servers.sh`).
2. **P2P:** both sides must listen on **9349** (BCH default) with matching PREFIX; use `P2POOL_P2P_PEER_DIAG=1` for handshake lines.
3. **Wire A/B:** `tools/compare_with_python.py HOST_CC HOST_PY` (P2P port 9349) — waits for a `shares` message and diffs the first packed share.

## Recommended fixes if something diverges

- **PREFIX / IDENTIFIER mismatch:** Update `network_config.cpp` to match the Python module you intend to join; rebuild and redeploy all cc nodes together.
- **Protocol disconnects:** Align `protocol_version` / `min_protocol_version` with the majority of the public mesh (see comments in `network_config.cpp` for BCH).
- **Empty tracker / different `best_share_hash`:** Normal immediately after restart; wait for P2P `shares` / `sharereply` ingestion. Ensure inbound **TCP 9349** is open if you want other nodes to backfill you.
- **`addr_from` 127.0.0.1:** Set `P2POOL_PUBLIC_IP` to the WAN IPv4 used for inbound P2P.

## Commit message (suggested)

```
Add P2P/HTTP compatibility diagnostics (/debug/sharechain, /debug/config)

Introduce compat_diag, peer handshake logging, Python-peer [VALIDATE],
optional wire compare, tools/compare_cc_servers.sh and compare_with_python.py,
and docs/COMPATIBILITY_MATRIX.md for jtoomim BCH interop.
```
