#!/usr/bin/env python3
"""
Проверка Stratum на всех сетях p2pool-cc: subscribe → authorize → (желательно) mining.notify.
Использование: из каталога p2pool-cc или с путём к config/*.conf
"""
from __future__ import annotations

import json
import os
import socket
import sys
import time
from pathlib import Path


def load_conf(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.split("#", 1)[0].strip().replace(" ", "")
        if not line or "=" not in line:
            continue
        k, _, v = line.partition("=")
        out[k] = v
    return out


def read_json_lines(sock: socket.socket, timeout: float = 5.0, max_lines: int = 24) -> list[dict]:
    sock.settimeout(timeout)
    buf = b""
    out: list[dict] = []
    while len(out) < max_lines:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            line = line.strip()
            if not line or line.startswith(b"<"):
                continue
            try:
                out.append(json.loads(line.decode("utf-8", errors="replace")))
            except json.JSONDecodeError:
                continue
    return out


def stratum_probe(host: str, port: int, worker: str, password: str = "x") -> tuple[bool, str]:
    try:
        s = socket.create_connection((host, port), timeout=10)
    except OSError as e:
        return False, f"connect: {e}"

    try:
        req_sub = {"id": 1, "method": "mining.subscribe", "params": ["p2pool-smoke/1.0"], "jsonrpc": "2.0"}
        s.sendall((json.dumps(req_sub) + "\n").encode())

        msgs = read_json_lines(s, timeout=3.0)
        sub_ok = any(m.get("id") == 1 and m.get("result") is not None and m.get("error") is None for m in msgs)
        if not sub_ok:
            err = next((m.get("error") for m in msgs if m.get("id") == 1), None)
            return False, f"subscribe failed: {err or msgs[:3]}"

        req_auth = {"id": 2, "method": "mining.authorize", "params": [worker, password], "jsonrpc": "2.0"}
        s.sendall((json.dumps(req_auth) + "\n").encode())

        msgs2 = read_json_lines(s, timeout=1.0)
        auth_ok = any(m.get("id") == 2 and m.get("result") is True for m in msgs2)
        all_msgs = msgs + msgs2
        has_notify = any(m.get("method") == "mining.notify" for m in all_msgs)
        has_set_diff = any(m.get("method") == "mining.set_difficulty" for m in all_msgs)

        if not auth_ok:
            err = next((m.get("error") for m in msgs2 if m.get("id") == 2), None)
            return False, f"authorize failed: {err or msgs2[:3]}"

        bits = []
        if has_set_diff:
            bits.append("set_difficulty")
        if has_notify:
            bits.append("notify")
        extra = f" ({', '.join(bits)})" if bits else " (no job lines yet — daemon может быть не синхронизирован)"
        return True, "OK" + extra
    finally:
        try:
            s.close()
        except OSError:
            pass


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    cfg_dir = root / "config"
    host = os.environ.get("SMOKE_STRATUM_HOST", "127.0.0.1")

    pools = [
        ("bitcoin", 9334),
        ("litecoin", 9327),
        ("bitcoincash", 9338),
        ("dash", 7903),
        ("digibyte", 5027),
    ]

    # Порты из конфига, если заданы stratum_port
    rows: list[tuple[str, int, str]] = []
    for net, default_port in pools:
        conf = load_conf(cfg_dir / f"{net}.conf")
        port = int(conf.get("stratum_port") or default_port)
        addr = conf.get("address", "").strip()
        if not addr:
            rows.append((net, port, f"MISSING address in config/{net}.conf"))
            continue
        worker = f"{addr}.smoke_py"
        rows.append((net, port, worker))

    print(f"Stratum smoke test → {host} (config dir {cfg_dir})", flush=True)
    print(time.strftime("%Y-%m-%d %H:%M:%S"), flush=True)
    ok_all = True
    for net, port, worker in rows:
        if worker.startswith("MISSING"):
            print(f"  {net:12} port {port:5}  FAIL  {worker}", flush=True)
            ok_all = False
            continue
        ok, msg = stratum_probe(host, port, worker)
        ok_all = ok_all and ok
        st = "OK  " if ok else "FAIL"
        print(f"  {net:12} port {port:5}  {st}  {msg}", flush=True)
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main())
