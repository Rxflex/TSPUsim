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
"""
import argparse
import os
import socket
import ssl
import time


def client_hello(sni: str) -> bytes:
    ctx = ssl.create_default_context()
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


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("host")
    p.add_argument("sni")
    p.add_argument("--port", type=int, default=443)
    p.add_argument("--split", type=int, default=0)
    p.add_argument("--tlsrec", type=int, default=0)
    p.add_argument("--junk", type=int, default=0)
    a = p.parse_args()

    hello = client_hello(a.sni)
    if a.tlsrec:
        hello = split_records(hello, a.tlsrec)
    chunks = [os.urandom(a.junk)] if a.junk else []
    chunks += [hello[: a.split], hello[a.split :]] if a.split else [hello]

    s = socket.create_connection((a.host, a.port), timeout=4)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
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
