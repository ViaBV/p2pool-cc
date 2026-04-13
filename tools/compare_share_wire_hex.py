#!/usr/bin/env python3
"""
Сравнение двух packed-share буферов (hex), как в P2P ``shares`` payload: varint type + varint len + contents.

Пример:
  python3 compare_share_wire_hex.py \\
    "$(grep 'first 64 bytes' cpp.log | head -1)" \\
    "$(grep 'first 64 bytes' py.log | head -1)"

Или из файлов (полный wire hex одной шары на строку):
  python3 compare_share_wire_hex.py --file-a a.hex --file-b b.hex

Вывод: длины, первый отличающийся байт, общий префикс (до 32 байт в hex).
"""

from __future__ import annotations

import argparse
import sys


def norm_hex(s: str) -> bytes:
    s = s.strip().replace(" ", "").replace("\n", "")
    if s.startswith("0x"):
        s = s[2:]
    if len(s) % 2:
        raise ValueError("odd hex length")
    return bytes.fromhex(s)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("hex_a", nargs="?", help="hex packed share A (optional if --file-a)")
    ap.add_argument("hex_b", nargs="?", help="hex packed share B")
    ap.add_argument("--file-a", help="file with one hex line")
    ap.add_argument("--file-b", help="file with one hex line")
    args = ap.parse_args()
    if args.file_a:
        a = norm_hex(open(args.file_a, encoding="utf-8").read())
    elif args.hex_a:
        a = norm_hex(args.hex_a)
    else:
        ap.error("need hex_a or --file-a")
    if args.file_b:
        b = norm_hex(open(args.file_b, encoding="utf-8").read())
    elif args.hex_b:
        b = norm_hex(args.hex_b)
    else:
        ap.error("need hex_b or --file-b")

    print(f"len_a={len(a)} len_b={len(b)}")
    m = min(len(a), len(b))
    i = 0
    while i < m and a[i] == b[i]:
        i += 1
    if i == m and len(a) == len(b):
        print("buffers identical")
        return 0
    print(f"first_diff_offset={i} (0-based)")
    if i < m:
        print(f"  a[{i}]={a[i]:02x} b[{i}]={b[i]:02x}")
    elif len(a) != len(b):
        print("  (length mismatch)")
    pref = a[: min(i, 32)]
    print(f"prefix_hex_32: {pref.hex()}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
