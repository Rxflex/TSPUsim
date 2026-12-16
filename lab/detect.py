#!/usr/bin/env python3
"""Looks for a TSPU-like box on the path by how it treats IP fragments.

Xue et al. (IMC 2022, section 5.3.1) found that TSPU buffers fragments,
discards a queue of more than 45 fragments and discards a queue that holds a
duplicate fragment. A Linux host accepts both. The probe sends UDP datagrams
to an echo service, split into 8-byte fragments, and checks which come back.

  detect.py TARGET [--port 7] [--timeout 2]

Needs root (raw socket) and a UDP echo service on the target; the lab
server provides one on port 7.
"""
import argparse
import os
import random
import socket
import struct


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ip_header(src: str, dst: str, ident: int, offset: int, more: bool, body: int) -> bytes:
    flags = (0x2000 if more else 0) | (offset // 8)
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + body, ident, flags, 64, socket.IPPROTO_UDP, 0,
                       socket.inet_aton(src), socket.inet_aton(dst))
    return head[:10] + struct.pack("!H", checksum(head)) + head[12:]


def fragments(src: str, dst: str, sport: int, dport: int, count: int, duplicate: bool) -> list[bytes]:
    """A UDP datagram cut into `count` 8-byte fragments (checksum 0 = none)."""
    payload = os.urandom(8 * count - 8)
    datagram = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ident = random.randint(1, 0xFFFF)
    out = []
    for i in range(count):
        piece = datagram[8 * i: 8 * i + 8]
        out.append(ip_header(src, dst, ident, 8 * i, i + 1 < count, len(piece)) + piece)
    if duplicate:
        out.insert(2, out[1])
    return out


def probe(target: str, port: int, timeout: float, count: int, duplicate: bool) -> bool:
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.connect((target, port))
    src, sport = udp.getsockname()
    udp.settimeout(timeout)
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    for frag in fragments(src, target, sport, port, count, duplicate):
        raw.sendto(frag, (target, 0))
    try:
        udp.recv(65535)
        return True
    except (TimeoutError, ConnectionRefusedError):
        return False
    finally:
        udp.close()
        raw.close()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target")
    ap.add_argument("--port", type=int, default=7)
    ap.add_argument("--timeout", type=float, default=2.0)
    args = ap.parse_args()
    cases = [
        ("1 fragment (control)", 1, False, True),
        ("45 fragments", 45, False, True),
        ("46 fragments", 46, False, False),
        ("4 fragments, one duplicated", 4, True, False),
    ]
    matches = 0
    for name, count, dup, tspu_passes in cases:
        got = probe(args.target, args.port, args.timeout, count, dup)
        matches += got == tspu_passes
        print(f"{name:30} {'echoed' if got else 'lost':7} (TSPU: {'echoed' if tspu_passes else 'lost'})")
    if not probe(args.target, args.port, args.timeout, 1, False):
        print("\nno echo at all: the target has no UDP echo service or the path drops UDP")
    elif matches == len(cases):
        print("\nfragment handling matches TSPU as measured in IMC 2022")
    else:
        print(f"\n{matches}/{len(cases)} cases match TSPU: probably no TSPU-like fragment queue on this path")


if __name__ == "__main__":
    main()
