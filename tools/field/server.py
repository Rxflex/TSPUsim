#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The far end of the field probes: run it on a server outside Russia.

Every TCP port answers the first bytes of a connection:
  "DL <bytes> <chunk>\\n"  sends <bytes> back in writes of <chunk> bytes;
  "UP\\n"                  reads until the client closes, then reports the
                           byte count;
  anything else           is echoed back, for as long as the client sends.
Every UDP port echoes each datagram.

Usage: server.py [--tcp 80,443,8443,47801] [--udp 443,47803]
"""

import argparse
import selectors
import socket
import threading
import time


def serve_tcp_client(conn: socket.socket) -> None:
    with conn:
        conn.settimeout(120)
        try:
            first = conn.recv(65536)
            if first.startswith(b"DL "):
                _, total, chunk = first.split(b"\n", 1)[0].split()[:3]
                total, chunk = int(total), max(1, min(int(chunk), 65536))
                block = b"\x5a" * chunk
                # One write, one segment: no Nagle, and a pause so the
                # kernel does not merge queued writes.
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sent = 0
                while sent < total:
                    n = min(chunk, total - sent)
                    conn.sendall(block[:n])
                    sent += n
                    time.sleep(0.003)
                return
            if first.startswith(b"UP"):
                got = len(first) - 3
                while data := conn.recv(65536):
                    got += len(data)
                conn.sendall(f"{got}\n".encode())
                return
            data = first
            while data:
                conn.sendall(data)
                data = conn.recv(65536)
        except (OSError, ValueError):
            return


def serve_tcp(port: int) -> None:
    lsock = socket.create_server(("0.0.0.0", port), reuse_port=False)
    lsock.listen(256)
    while True:
        conn, _ = lsock.accept()
        threading.Thread(target=serve_tcp_client, args=(conn,), daemon=True).start()


def serve_udp(ports: list[int]) -> None:
    sel = selectors.DefaultSelector()
    for port in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("0.0.0.0", port))
        sel.register(s, selectors.EVENT_READ)
    while True:
        for key, _ in sel.select():
            data, peer = key.fileobj.recvfrom(65536)
            key.fileobj.sendto(data, peer)


def ports(text: str) -> list[int]:
    return [int(p) for p in text.split(",") if p.strip()]


def main() -> None:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--tcp", default="80,443,8443,47801,47802,47803,47804,47805")
    ap.add_argument("--udp", default="443,47803")
    args = ap.parse_args()
    for port in ports(args.tcp):
        threading.Thread(target=serve_tcp, args=(port,), daemon=True).start()
    print(f"tcp {args.tcp} udp {args.udp}", flush=True)
    serve_udp(ports(args.udp))


if __name__ == "__main__":
    main()
