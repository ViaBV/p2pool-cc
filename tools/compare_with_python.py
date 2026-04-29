#!/usr/bin/env python3
"""
Minimal p2pool P2P client: connect to two peers, read until a packed share appears in a "shares"
message, then compare first share wire byte-by-byte.

Usage:
  compare_with_python.py [--port N] HOST_CC HOST_PY
  compare_with_python.py <SERVER_PUBLIC_IP_A> <SERVER_PUBLIC_IP_B>

Requires TCP reachability to P2P ports (default 9349 for BCH). Not the Stratum port (9338).
Set P2POOL_PUBLIC_IP to your public IPv4 in the environment if peers reset immediately.
"""

from __future__ import annotations

import argparse
import hashlib
import socket
import struct
import sys
import time
from typing import Optional, Tuple

# jtoomim p2pool BCH PREFIX (same as p2pool-cc network_config)
BCH_PREFIX = bytes([0xAC, 0x9A, 0x8F, 0xDA, 0x9A, 0x91, 0x1B, 0xCE])
PROTOCOL_DEFAULT = 3502


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def append_varint(out: bytearray, v: int) -> None:
    if v < 0xFD:
        out.append(v)
    elif v <= 0xFFFF:
        out += bytes([0xFD]) + struct.pack("<H", v)
    else:
        out += bytes([0xFE]) + struct.pack("<I", v)


def append_varstr(out: bytearray, s: bytes) -> None:
    append_varint(out, len(s))
    out += s


def push_ipv4_mapped(out: bytearray, ip: str) -> None:
    out += b"\x00" * 10 + b"\xff\xff"
    try:
        packed = socket.inet_aton(ip)
    except OSError:
        packed = b"\x00\x00\x00\x00"
    out += packed


def build_version_payload(
    protocol: int,
    services: int,
    peer_ip: str,
    peer_port: int,
    my_ip: str,
    my_p2p_port: int,
    nonce: int,
    user_agent: str,
) -> bytes:
    pl = bytearray()
    pl += struct.pack("<I", protocol)
    pl += struct.pack("<Q", services)
    pl += struct.pack("<Q", services)
    push_ipv4_mapped(pl, peer_ip)
    pl += struct.pack(">H", peer_port)
    pl += struct.pack("<Q", services)
    push_ipv4_mapped(pl, my_ip)
    pl += struct.pack(">H", my_p2p_port)
    pl += struct.pack("<Q", nonce)
    append_varstr(pl, user_agent.encode("utf-8", errors="replace"))
    pl += struct.pack("<I", 1)
    pl += b"\x00" * 32
    return bytes(pl)


def build_frame(prefix: bytes, cmd: str, payload: bytes) -> bytes:
    hdr = bytearray(28)
    hdr[0:8] = prefix
    cmdb = cmd.encode("ascii", errors="replace")[:12].ljust(12, b"\x00")
    hdr[8:20] = cmdb
    struct.pack_into("<I", hdr, 20, len(payload))
    ck = sha256d(payload if payload else b"\x00"[:0])
    hdr[24:28] = ck[0:4]
    return bytes(hdr) + payload


def read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("peer closed")
        buf += chunk
    return bytes(buf)


def read_message(sock: socket.socket, prefix: bytes) -> Tuple[str, bytes]:
    hdr = read_exact(sock, 28)
    if hdr[0:8] != prefix:
        raise ValueError("bad PREFIX")
    cmd = hdr[8:20].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    ln = struct.unpack_from("<I", hdr, 20)[0]
    if ln > 8_000_000:
        raise ValueError("length too large")
    payload = read_exact(sock, ln) if ln else b""
    ck = sha256d(payload if payload else b"")
    if ck[0:4] != hdr[24:28]:
        raise ValueError("checksum mismatch")
    return cmd, payload


def read_varint(data: bytes, pos: int) -> Tuple[int, int]:
    if pos >= len(data):
        raise ValueError("eof varint")
    b = data[pos]
    pos += 1
    if b < 0xFD:
        return b, pos
    if b == 0xFD:
        return struct.unpack_from("<H", data, pos)[0], pos + 2
    if b == 0xFE:
        return struct.unpack_from("<I", data, pos)[0], pos + 4
    return struct.unpack_from("<Q", data, pos)[0], pos + 8


def first_packed_share_wire_from_shares_payload(payload: bytes) -> Optional[bytes]:
    if not payload:
        return None
    pos = 0
    n, pos = read_varint(payload, pos)
    if n == 0:
        return None
    item_start = pos
    st, pos = read_varint(payload, pos)
    ln, pos = read_varint(payload, pos)
    if pos + ln > len(payload):
        return None
    return payload[item_start : pos + ln]


def fetch_first_share_wire(host: str, port: int, prefix: bytes, timeout: float = 25.0) -> bytes:
    public_ip = os_getenv_ip()
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        peer_ip = s.getpeername()[0]
        nonce = int(time.time() * 1e9) ^ (port << 16)
        ua = b"/p2pool-cc-compare:0.1.0/"
        vpl = build_version_payload(
            PROTOCOL_DEFAULT,
            0,
            peer_ip,
            port,
            public_ip,
            port,
            nonce,
            ua.decode(),
        )
        s.sendall(build_frame(prefix, "version", vpl))
        deadline = time.time() + timeout
        while time.time() < deadline:
            cmd, pl = read_message(s, prefix)
            if cmd == "shares" and pl:
                w = first_packed_share_wire_from_shares_payload(pl)
                if w:
                    return w
            # ignore sharereq, ping, sharereply, addrs, etc.
        raise TimeoutError("no shares message with a packed share")


def os_getenv_ip() -> str:
    import os

    v = os.environ.get("P2POOL_PUBLIC_IP", "").strip()
    if v:
        return v
    return "203.0.113.1"


def diff_wires(a: bytes, b: bytes) -> None:
    print("[WIRE_COMPARE] Share wire format (first peer vs second peer):")
    print(f"  Wire A size: {len(a)}, wire B size: {len(b)}")
    m = min(len(a), len(b))
    i = 0
    while i < m and a[i] == b[i]:
        i += 1
    if i == len(a) and len(a) == len(b):
        print("  (identical)")
        return
    print(f"  First diff at byte offset: {i}")
    if i < len(a) and i < len(b):
        print(f"  Byte A: 0x{a[i]:02x}  Byte B: 0x{b[i]:02x}")
    print("  Field hint: offset 0 = share_type varint; then varstr length + share contents.")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("host_cc", help="First host (e.g. p2pool-cc)")
    ap.add_argument("host_py", help="Second host (e.g. Python p2pool)")
    ap.add_argument("--port", type=int, default=9349, help="P2P port (both hosts)")
    args = ap.parse_args()

    try:
        w1 = fetch_first_share_wire(args.host_cc, args.port, BCH_PREFIX)
        w2 = fetch_first_share_wire(args.host_py, args.port, BCH_PREFIX)
    except Exception as e:
        print("Error:", e, file=sys.stderr)
        return 2

    diff_wires(w1, w2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
