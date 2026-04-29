#!/usr/bin/env python3
"""
Stratum TCP load test: subscribe → authorize → mining.submit loop.
Targets StratumAsioServer (--stratum-asio-test) or any Stratum v1 listener.

Example:
  python3 tests/stratum_load_test.py --host 127.0.0.1 --port 19338 --clients 100 --duration 60
"""
from __future__ import annotations

import argparse
import json
import random
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Optional


def percentile(sorted_vals: list[float], p: float) -> float:
    """p in [0, 100]. Linear interpolation between closest ranks."""
    if not sorted_vals:
        return 0.0
    if p <= 0:
        return sorted_vals[0]
    if p >= 100:
        return sorted_vals[-1]
    k = (len(sorted_vals) - 1) * (p / 100.0)
    lo = int(k)
    hi = min(lo + 1, len(sorted_vals) - 1)
    if lo == hi:
        return sorted_vals[lo]
    return sorted_vals[lo] * (hi - k) + sorted_vals[hi] * (k - lo)


def read_one_json(sock: socket.socket, buf: bytearray, deadline: float) -> Optional[dict]:
    while time.monotonic() < deadline:
        if b"\n" in buf:
            line, rest = buf.split(b"\n", 1)
            buf[:] = rest
            line = line.strip()
            if not line:
                continue
            try:
                return json.loads(line.decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                continue
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock.settimeout(min(0.25, max(0.02, remaining)))
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            continue
        except OSError:
            return None
        if not chunk:
            return None
        buf.extend(chunk)
    return None


def wait_for_id(sock: socket.socket, buf: bytearray, expect_id: int, deadline: float) -> Optional[dict]:
    while time.monotonic() < deadline:
        m = read_one_json(sock, buf, deadline)
        if m is None:
            return None
        if m.get("id") == expect_id:
            return m
    return None


@dataclass
class ClientResult:
    submits_sent: int = 0
    submit_responses: int = 0
    accepts: int = 0
    rejects: int = 0
    socket_errors: int = 0
    lat_ms: list[float] = field(default_factory=list)
    set_difficulty_values: list[float] = field(default_factory=list)


def run_client(
    host: str,
    port: int,
    duration_sec: float,
    client_idx: int,
    submit_sleep_min: float,
    submit_sleep_max: float,
    read_timeout: float,
    vardiff_check: bool,
) -> ClientResult:
    r = ClientResult()
    worker = f"loadtest.w{client_idx}.x"
    try:
        sock = socket.create_connection((host, port), timeout=15)
    except OSError:
        r.socket_errors += 1
        return r

    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass

    buf = bytearray()

    def send_obj(obj: dict) -> None:
        sock.sendall((json.dumps(obj) + "\n").encode())

    try:
        send_obj({"id": 1, "method": "mining.subscribe", "params": ["stratum-load/1.0"], "jsonrpc": "2.0"})
        m1 = wait_for_id(sock, buf, 1, time.monotonic() + read_timeout)
        if not m1 or m1.get("error") is not None or m1.get("result") is None:
            r.socket_errors += 1
            return r

        send_obj({"id": 2, "method": "mining.authorize", "params": [worker, "x"], "jsonrpc": "2.0"})
        deadline_auth = time.monotonic() + read_timeout
        auth_ok = False
        while time.monotonic() < deadline_auth:
            m = read_one_json(sock, buf, deadline_auth)
            if m is None:
                break
            if vardiff_check and m.get("method") == "mining.set_difficulty":
                params = m.get("params") or []
                if params and isinstance(params[0], (int, float)):
                    r.set_difficulty_values.append(float(params[0]))
            if m.get("id") == 2:
                auth_ok = bool(m.get("result"))
                break
        if not auth_ok:
            r.socket_errors += 1
            return r

        end = time.monotonic() + duration_sec
        next_id = 3
        fake_job = "00cafe00"

        while time.monotonic() < end:
            if submit_sleep_max > 0:
                time.sleep(random.uniform(submit_sleep_min, submit_sleep_max))
            req_id = next_id
            next_id += 1
            send_obj(
                {
                    "id": req_id,
                    "method": "mining.submit",
                    "params": [worker, fake_job, "00000001", "deadbeef", "cafebabe"],
                    "jsonrpc": "2.0",
                }
            )
            r.submits_sent += 1
            t0 = time.perf_counter()
            dln = time.monotonic() + read_timeout
            got: Optional[dict] = None
            while time.monotonic() < dln:
                m = read_one_json(sock, buf, dln)
                if m is None:
                    break
                if vardiff_check and m.get("method") == "mining.set_difficulty":
                    params = m.get("params") or []
                    if params and isinstance(params[0], (int, float)):
                        r.set_difficulty_values.append(float(params[0]))
                if m.get("id") == req_id:
                    got = m
                    break
            lat = (time.perf_counter() - t0) * 1000.0
            if got is None:
                r.socket_errors += 1
                continue
            r.submit_responses += 1
            r.lat_ms.append(lat)
            if got.get("result") is True:
                r.accepts += 1
            else:
                r.rejects += 1
    except OSError:
        r.socket_errors += 1
    finally:
        try:
            sock.close()
        except OSError:
            pass

    return r


def aggregate(results: list[ClientResult]) -> dict:
    lat: list[float] = []
    sd: list[float] = []
    tot = ClientResult()
    for cr in results:
        tot.submits_sent += cr.submits_sent
        tot.submit_responses += cr.submit_responses
        tot.accepts += cr.accepts
        tot.rejects += cr.rejects
        tot.socket_errors += cr.socket_errors
        lat.extend(cr.lat_ms)
        sd.extend(cr.set_difficulty_values)
    lat.sort()
    return {
        "tot": tot,
        "lat_sorted": lat,
        "set_diffs": sd,
        "p50": percentile(lat, 50),
        "p95": percentile(lat, 95),
        "p99": percentile(lat, 99),
    }


def print_table(title: str, rows: list[tuple[str, str]]) -> None:
    w0 = max(len(r[0]) for r in rows) if rows else 0
    w1 = max(len(r[1]) for r in rows) if rows else 0
    print(title)
    for a, b in rows:
        print(f"  {a:<{w0}}  {b:>{w1}}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Stratum load test (subscribe / authorize / submit).")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=19338)
    ap.add_argument("--clients", type=int, default=10)
    ap.add_argument("--duration", type=float, default=30.0, help="Seconds each client runs the submit loop")
    ap.add_argument("--read-timeout", type=float, default=8.0, help="Per-operation socket read deadline (seconds)")
    ap.add_argument(
        "--submit-interval-min",
        type=float,
        default=0.0,
        help="Minimum sleep between submits (seconds); use with --submit-interval-max for rate spread",
    )
    ap.add_argument(
        "--submit-interval-max",
        type=float,
        default=0.0,
        help="If > submit-interval-min, random sleep in [min,max] between submits (emulates mixed miner rates)",
    )
    ap.add_argument(
        "--vardiff-check",
        action="store_true",
        help="Record mining.set_difficulty params (initial set on authorize; vardiff needs accepted shares on real pool)",
    )
    ap.add_argument("--min-submit-responses", type=int, default=0, help="Exit 1 if fewer JSON responses for submits")
    ap.add_argument(
        "--max-socket-errors",
        type=int,
        default=-1,
        help="If >= 0, exit 1 when total socket_errors + missing submit responses exceeds this",
    )
    ap.add_argument("--fail-if-p95-ms", type=float, default=0.0, help="If > 0, exit 1 when p95 latency exceeds this")
    args = ap.parse_args()

    if args.clients < 1:
        print("clients must be >= 1", file=sys.stderr)
        return 2
    if args.duration <= 0:
        print("duration must be > 0", file=sys.stderr)
        return 2
    smin = args.submit_interval_min
    smax = args.submit_interval_max if args.submit_interval_max > 0 else smin

    t_wall0 = time.perf_counter()
    results: list[ClientResult] = []
    with ThreadPoolExecutor(max_workers=args.clients) as ex:
        futs = [
            ex.submit(
                run_client,
                args.host,
                args.port,
                args.duration,
                i,
                smin,
                max(smin, smax),
                args.read_timeout,
                args.vardiff_check,
            )
            for i in range(args.clients)
        ]
        for f in as_completed(futs):
            results.append(f.result())
    wall = time.perf_counter() - t_wall0

    agg = aggregate(results)
    agg["thr"] = agg["tot"].submit_responses / wall if wall > 0 else 0.0
    lat = agg["lat_sorted"]
    tot = agg["tot"]

    missing = tot.submits_sent - tot.submit_responses
    combined_err = tot.socket_errors + max(0, missing)

    print()
    print_table(
        "=== Stratum load test summary ===",
        [
            ("host:port", f"{args.host}:{args.port}"),
            ("clients", str(args.clients)),
            ("wall_clock_s", f"{wall:.3f}"),
            ("submits_sent", str(tot.submits_sent)),
            ("submit_json_responses", str(tot.submit_responses)),
            ("accepts (result true)", str(tot.accepts)),
            ("rejects / invalid", str(tot.rejects)),
            ("socket_errors", str(tot.socket_errors)),
            ("missing_responses", str(missing)),
            ("throughput_resp_per_s", f"{agg['thr']:.2f}"),
        ],
    )

    if lat:
        print()
        print_table(
            "=== Latency (ms) for submit RPC round-trip ===",
            [
                ("count", str(len(lat))),
                ("min", f"{lat[0]:.3f}"),
                ("max", f"{lat[-1]:.3f}"),
                ("avg", f"{sum(lat) / len(lat):.3f}"),
                ("p95", f"{agg['p95']:.3f}"),
                ("p99", f"{agg['p99']:.3f}"),
            ],
        )
    else:
        print("\n(no submit latencies — no successful JSON responses)")

    if args.vardiff_check and agg["set_diffs"]:
        uniq = sorted(set(agg["set_diffs"]))
        print()
        print(f"mining.set_difficulty events: {len(agg['set_diffs'])} (unique values: {uniq[:12]}{'…' if len(uniq) > 12 else ''})")
        print(
            "Note: with --stratum-asio-test the submit handler rejects all shares; "
            "vardiff will not ramp from accepted traffic. On a real pool, vary --submit-interval-* and watch values."
        )

    rc = 0
    if args.min_submit_responses > 0 and tot.submit_responses < args.min_submit_responses:
        print(f"\nFAIL: submit_responses {tot.submit_responses} < --min-submit-responses {args.min_submit_responses}", file=sys.stderr)
        rc = 1
    if args.max_socket_errors >= 0 and combined_err > args.max_socket_errors:
        print(
            f"\nFAIL: combined errors {combined_err} > --max-socket-errors {args.max_socket_errors}",
            file=sys.stderr,
        )
        rc = 1
    if args.fail_if_p95_ms > 0 and lat and agg["p95"] > args.fail_if_p95_ms:
        print(f"\nFAIL: p95 {agg['p95']:.3f} ms > --fail-if-p95-ms {args.fail_if_p95_ms}", file=sys.stderr)
        rc = 1

    return rc


if __name__ == "__main__":
    sys.exit(main())
