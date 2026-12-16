#!/usr/bin/env python3
"""Send a real TLS ClientHello through the lab, optionally reshaped the way
circumvention tools reshape it, and report what came back.

  probe.py HOST SNI [--split N] [--tlsrec N] [--junk N] [--port 443]

--split N   send the first N bytes of the ClientHello in one TCP segment and
            the rest in another (TCP segmentation)
--tlsrec N  cut the handshake into two TLS records after N bytes
            (TLS record fragmentation; servers must accept it)
--junk N    send N random bytes before the ClientHello (breaks the
            handshake on a real server; shows the DPI giving up)
--fake SNI  before the real hello, inject a ClientHello for SNI through a
            raw socket, fooled the way zapret does it (needs root):
--fool badseq|ttl=N
            badseq: a random sequence number the server drops as out of
            window (default); ttl=N: a TTL too small to reach the server
--repeats N number of fakes (default 1)
--classic   offer a classic key share only, which changes the JA4: the
            "change the fingerprint" workaround against fingerprint blocks
"""
import argparse
import os
import random
import socket
import ssl
import struct
import time


def client_hello(sni: str, small: bool = False) -> bytes:
    ctx = ssl.create_default_context()
    if small:
        # A classic key share keeps the hello in one packet, like zapret's decoys.
        ctx.set_ecdh_curve("prime256v1")
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    tls = ctx.wrap_bio(ssl.MemoryBIO(), out := ssl.MemoryBIO(), server_hostname=sni)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def split_records(hello: bytes, at: int) -> bytes:
    body = hello[5:]
    head = hello[:3]
    parts = (body[:at], body[at:])
    return b"".join(head + len(p).to_bytes(2, "big") + p for p in parts)


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def inject(sock: socket.socket, payload: bytes, fool: str) -> None:
    """Sends payload as a TCP segment of sock's connection, fooled so the
    server drops it while an in-path DPI may still read it."""
    (src, sport), (dst, dport) = sock.getsockname(), sock.getpeername()
    ttl = int(fool.split("=")[1]) if fool.startswith("ttl=") else 64
    seq = random.getrandbits(32)  # badseq: far outside the server's window
    if fool.startswith("ttl="):
        seq = 0  # the server never sees it; any value will do
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, 0x18, 65535, 0, 0) + payload
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), random.getrandbits(16), 0, ttl, 6, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    raw.sendto(ip + tcp, (dst, 0))
    raw.close()


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("host")
    p.add_argument("sni")
    p.add_argument("--port", type=int, default=443)
    p.add_argument("--split", type=int, default=0)
    p.add_argument("--tlsrec", type=int, default=0)
    p.add_argument("--junk", type=int, default=0)
    p.add_argument("--fake")
    p.add_argument("--fool", default="badseq")
    p.add_argument("--repeats", type=int, default=1)
    p.add_argument("--classic", action="store_true",
                   help="classic key share only: a different JA4, as when a client changes its fingerprint")
    a = p.parse_args()

    hello = client_hello(a.sni, small=a.classic)
    if a.tlsrec:
        hello = split_records(hello, a.tlsrec)
    chunks = [os.urandom(a.junk)] if a.junk else []
    chunks += [hello[: a.split], hello[a.split :]] if a.split else [hello]

    s = socket.create_connection((a.host, a.port), timeout=4)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    for _ in range(a.repeats if a.fake else 0):
        inject(s, client_hello(a.fake, small=True), a.fool)
        time.sleep(0.02)
    try:
        for chunk in chunks:
            s.sendall(chunk)
            time.sleep(0.05)  # keep the chunks in separate segments
        reply = s.recv(5)
        if not reply:
            print("closed: the connection ended without a reply")
        elif reply[0] == 0x16:
            print("ok: ServerHello received, the handshake got through")
        else:
            print(f"reply: {reply.hex()} (not a handshake)")
    except ConnectionResetError:
        print("reset: the connection was reset (RST)")
    except BrokenPipeError:
        print("closed: the peer closed the connection while we were sending")
    except TimeoutError:
        print("timeout: nothing came back (packets dropped)")
    finally:
        s.close()


if __name__ == "__main__":
    main()
