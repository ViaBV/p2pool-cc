#!/usr/bin/env python3
"""
Подключение к p2pool P2P (не Stratum): читать кадры и печатать сообщения ``shares``.

Зависимости: только стандартная библиотека.

Пример (BCH, порт P2P как у jtoomim / p2pool-bch):
  ./p2p_shares_sniffer.py <SERVER_PUBLIC_IP_B> 9349

Переменные окружения:
  P2POOL_PUBLIC_IP  — IPv4 для addr_from в version (по умолчанию 1.1.1.1)

Структура packed share на wire (как в C++ ``ingestPackedShareList`` / Python p2pool):
  - varint: share_type (для BCH NewShare обычно 33; старый тип 17 и др.)
  - varint: длина contents в байтах
  - contents: тело share (см. разбор ниже)

Внутри contents (упрощённо, без segwit_data для BCH при share_type < SEGWIT_ACTIVATION, обычно 33):
  - min_header:
      * varint: block header version (Bitcoin block version в шапке шары)
      * 32 байта: prev_block (хеш предыдущего *блока* Bitcoin, порядок байт как в блоке — LE uint256 в памяти как в C++)
      * 4 байта LE: timestamp
      * 4 байта LE: bits (compact target)
      * 4 байта LE: nonce
  - share_info (начало — как в jtoomim ``checkShare``):
      * 32 байта: previous_share_hash (родитель в *sharechain* p2pool; тот же порядок, что и Int256 в Python p2pool)
      * varstr: generation transaction (coinbase) …
      * далее: nonce miner / pubkey / subsidy / donation / stale / desired_version / new_tx_hashes / tx_refs /
        far_share_hash (32) / max_bits (4 LE) / bits (4 LE) / timestamp (4 LE) / absheight (varint) / abswork (varint) …

Важно для сравнения с логами C++ ``uint256_hex_be``:
  отображение 32-байтовых хешей в «explorer» формате — байт 31 первым в hex строке (big-endian визуализация).

Сообщение ``shares`` на уровне P2P payload:
  - varint: количество packed shares подряд
  - N раз packed share

Кадр TCP p2pool:
  8 PREFIX | 12 command ASCII NUL-padded | 4 LE payload length | 4 LE checksum (first 4 bytes of sha256d(payload))
"""

from __future__ import annotations

import argparse
import hashlib
import os
import random
import socket
import struct
import sys
import time
from typing import List, Optional, Tuple


def sha256d(b: bytes) -> bytes:
    h = hashlib.sha256(b).digest()
    return hashlib.sha256(h).digest()


def read_exact(sock: socket.socket, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise EOFError("peer closed")
        out += chunk
    return bytes(out)


def encode_varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return bytes([0xFD]) + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return bytes([0xFE]) + struct.pack("<I", n)
    return bytes([0xFF]) + struct.pack("<Q", n)


def encode_varstr(s: bytes) -> bytes:
    return encode_varint(len(s)) + s


def read_varint(data: bytes, pos: int) -> Tuple[int, int]:
    if pos >= len(data):
        raise ValueError("varint past end")
    b = data[pos]
    pos += 1
    if b < 0xFD:
        return b, pos
    if b == 0xFD:
        return struct.unpack_from("<H", data, pos)[0], pos + 2
    if b == 0xFE:
        return struct.unpack_from("<I", data, pos)[0], pos + 4
    return struct.unpack_from("<Q", data, pos)[0], pos + 8


def read_varstr(data: bytes, pos: int) -> Tuple[bytes, int]:
    ln, pos = read_varint(data, pos)
    if pos + ln > len(data):
        raise ValueError("varstr past end")
    return data[pos : pos + ln], pos + ln


def uint256_hex_be(raw32: bytes) -> str:
    if len(raw32) != 32:
        return raw32.hex()
    return raw32[::-1].hex()


def build_version_payload(
    protocol: int,
    peer_ip: str,
    peer_port: int,
    my_ip: str,
    my_p2p_port: int,
    nonce: int,
    user_agent: str,
    best_share: bytes,
) -> bytes:
    def ipv4_mapped(ip: str) -> bytes:
        packed = socket.inet_aton(ip)
        return b"\x00" * 10 + b"\xff\xff" + packed

    out = bytearray()
    out += struct.pack("<I", protocol)
    out += struct.pack("<Q", 0)  # services
    out += struct.pack("<Q", 0) + ipv4_mapped(peer_ip) + struct.pack(">H", peer_port)
    out += struct.pack("<Q", 0) + ipv4_mapped(my_ip) + struct.pack(">H", my_p2p_port)
    out += struct.pack("<Q", nonce)
    out += encode_varstr(user_agent.encode("utf-8"))
    out += struct.pack("<I", 1)  # mode
    out += best_share if len(best_share) == 32 else bytes(32)
    return bytes(out)


def build_frame(prefix: bytes, cmd: str, payload: bytes) -> bytes:
    cmd_b = cmd.encode("ascii")[:12].ljust(12, b"\x00")
    ln = struct.pack("<I", len(payload))
    ck = sha256d(payload)[:4] if payload else sha256d(b"")[:4]
    return prefix + cmd_b + ln + ck + payload


def parse_min_header_and_share_info_head(contents: bytes) -> dict:
    """Минимальный разбор для NewShare без segwit_data (BCH)."""
    pos = 0
    ver, pos = read_varint(contents, pos)
    if pos + 32 + 12 > len(contents):
        return {"error": "short contents for min_header"}
    prev_block = contents[pos : pos + 32]
    pos += 32
    ts, bits, nonce = struct.unpack_from("<III", contents, pos)
    pos += 12
    prev_share = contents[pos : pos + 32]
    pos += 32
    return {
        "min_header_version": ver,
        "prev_block_hex_be": uint256_hex_be(prev_block),
        "min_header_timestamp": ts,
        "min_header_bits": bits,
        "min_header_nonce": nonce,
        "previous_share_hash_hex_be": uint256_hex_be(prev_share),
        "coinbase_start_offset": pos,
    }


def parse_shares_payload(payload: bytes) -> None:
    pos = 0
    n, pos = read_varint(payload, pos)
    print(f"  shares count varint -> {n}")
    idx = 0
    while pos < len(payload) and idx < n:
        item_start = pos
        st, pos = read_varint(payload, pos)
        clen, pos = read_varint(payload, pos)
        if pos + clen > len(payload):
            print(f"  share[{idx}]: truncated (need {clen} at {pos}, have {len(payload) - pos})")
            break
        wire = payload[item_start : pos + clen]
        pos += clen
        print(f"\n  --- packed share[{idx}] type={st} packed_len={len(wire)} ---")
        print(f"  first 64 bytes: {wire[:64].hex()}")
        try:
            _, pos2 = read_varint(wire, 0)
            contents, pos2 = read_varstr(wire, pos2)
            mh = parse_min_header_and_share_info_head(contents)
            if "error" in mh:
                print(f"  parse: {mh['error']}")
            else:
                print(f"  min_header_version (block): {mh['min_header_version']}")
                print(f"  prev_block (Bitcoin): {mh['prev_block_hex_be']}")
                print(f"  min_header ts/bits/nonce: {mh['min_header_timestamp']} / {mh['min_header_bits']:08x} / {mh['min_header_nonce']}")
                print(f"  previous_share_hash (sharechain): {mh['previous_share_hash_hex_be']}")
        except Exception as e:  # noqa: BLE001
            print(f"  parse exception: {e}")
        idx += 1


def read_message(sock: socket.socket, prefix: bytes) -> Tuple[str, bytes]:
    hdr = read_exact(sock, 28)
    if hdr[:8] != prefix:
        raise ValueError(f"bad prefix {hdr[:8].hex()}")
    cmd = hdr[8:20].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    ln = struct.unpack_from("<I", hdr, 20)[0]
    if ln > 16_000_000:
        raise ValueError("length too large")
    payload = read_exact(sock, ln) if ln else b""
    ck = sha256d(payload)[:4] if payload else sha256d(b"")[:4]
    if hdr[24:28] != ck:
        raise ValueError("checksum mismatch")
    return cmd, payload


def main() -> int:
    ap = argparse.ArgumentParser(description="p2pool P2P: wait for 'shares' and dump wire (stdlib only).")
    ap.add_argument("host", help="peer host")
    ap.add_argument("port", type=int, help="P2P port (BCH often 9349)")
    ap.add_argument("--protocol", type=int, default=3502, help="p2pool protocol version (BCH default 3502)")
    ap.add_argument(
        "--prefix-hex",
        default="ac9a8fda9a911bce",
        help="8-byte network prefix hex (default BCH jtoomim)",
    )
    args = ap.parse_args()
    prefix = bytes.fromhex(args.prefix_hex)
    if len(prefix) != 8:
        ap.error("prefix must be 8 bytes hex (16 hex chars)")

    peer_ip = socket.gethostbyname(args.host)
    my_ip = os.environ.get("P2POOL_PUBLIC_IP", "1.1.1.1")
    nonce = random.getrandbits(64)
    ua = "/p2p_shares_sniffer:1/"
    vpl = build_version_payload(args.protocol, peer_ip, args.port, my_ip, args.port, nonce, ua, bytes(32))
    frame = build_frame(prefix, "version", vpl)

    sock = socket.create_connection((args.host, args.port), timeout=30)
    try:
        sock.sendall(frame)
        print(f"sent version to {args.host}:{args.port} protocol={args.protocol}", flush=True)
        t0 = time.time()
        while time.time() - t0 < 600:
            sock.settimeout(120)
            cmd, payload = read_message(sock, prefix)
            print(f"\n<< cmd={cmd!r} payload_len={len(payload)}", flush=True)
            if cmd == "shares":
                print("[P2P IN] shares payload dump:", flush=True)
                parse_shares_payload(payload)
            elif cmd == "version" and len(payload) >= 4:
                prot = struct.unpack_from("<I", payload, 0)[0]
                print(f"  (version protocol={prot} from peer)", flush=True)
            elif len(payload) <= 256:
                print(f"  hex: {payload.hex()}", flush=True)
    except (EOFError, OSError, ValueError) as e:
        print(f"stopped: {e}", file=sys.stderr)
        return 1
    finally:
        sock.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
