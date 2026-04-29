#!/usr/bin/env bash
# Compare /debug/sharechain from two p2pool-cc (or compatible) HTTP endpoints.
# Usage: compare_cc_servers.sh [URL1] [URL2]
# Example: ./tools/compare_cc_servers.sh http://<SERVER_PUBLIC_IP_B>:9338 http://<SERVER_PUBLIC_IP_A>:9338

set -euo pipefail

URL1="${1:-http://<SERVER_PUBLIC_IP_B>:9338}"
URL2="${2:-http://<SERVER_PUBLIC_IP_A>:9338}"

path1="${URL1%/}/debug/sharechain"
path2="${URL2%/}/debug/sharechain"

echo "Fetching: $path1"
echo "Fetching: $path2"

J1=$(curl -sS --connect-timeout 8 --max-time 25 "$path1" || echo '{"_curl_error":true}')
J2=$(curl -sS --connect-timeout 8 --max-time 25 "$path2" || echo '{"_curl_error":true}')

python3 - <<'PY' "$J1" "$J2" "$URL1" "$URL2"
import json, sys
j1s, j2s, u1, u2 = sys.argv[1:5]

def load(label, raw):
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        print(f"{label}: invalid JSON")
        return None

a = load("server1", j1s)
b = load("server2", j2s)
if a is None or b is None:
    sys.exit(2)

if a.get("_curl_error") or b.get("_curl_error"):
    print("DIFFERENT NETWORK: HTTP fetch failed for one or both URLs")
    sys.exit(1)

id_a = a.get("network_identifier")
id_b = b.get("network_identifier")
best_a = a.get("best_share_hash")
best_b = b.get("best_share_hash")

reasons = []
if id_a != id_b:
    reasons.append(f"network_identifier mismatch ({id_a!r} vs {id_b!r})")
if best_a is not None and best_b is not None and best_a != best_b:
    reasons.append(f"best_share_hash differs (normal if trackers not synced): {best_a[:16]}… vs {best_b[:16]}…")

if id_a == id_b and id_a is not None:
    print(f"SAME NETWORK (identifier matches): {id_a}")
    print(f"  {u1} best_share_hash={best_a}")
    print(f"  {u2} best_share_hash={best_b}")
    sys.exit(0)

print("DIFFERENT NETWORK:", "; ".join(reasons) if reasons else "unknown")
sys.exit(1)
PY
