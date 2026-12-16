#!/usr/bin/env python3
"""The echo-server experiment of IMC 2022 (section 7.2), for asymmetric paths.

A subscriber host runs a TCP echo service on port 443. A client outside
connects and sends a ClientHello with a blocked SNI; the server echoes it.
A box that sees both directions saw the remote SYN, knows the subscriber is
the server and ignores the flow. A box that sees only upstream traffic sees
the subscriber's SYN/ACK first, takes the subscriber for the client, reads
the echoed ClientHello and blocks.

  echo.py serve [--port 443]                 # on the subscriber side
  echo.py hello HOST SNI [--port 443]        # from outside
"""
import argparse
import socket
import ssl
import threading


def client_hello(sni: str) -> bytes:
    ctx = ssl.create_default_context()
    ctx.set_ecdh_curve("prime256v1")  # keeps the hello in one segment
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    tls = ctx.wrap_bio(ssl.MemoryBIO(), out := ssl.MemoryBIO(), server_hostname=sni)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def handle(conn: socket.socket) -> None:
    with conn:
        while data := conn.recv(65535):
            conn.sendall(data)


def serve(port: int) -> None:
    srv = socket.create_server(("0.0.0.0", port), reuse_port=True)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


def hello(host: str, sni: str, port: int, timeout: float) -> None:
    sent = client_hello(sni)
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(sent)
        got, rounds = b"", 0
        try:
            while len(got) < len(sent) and (chunk := sock.recv(65535)):
                got += chunk
            # SNI-II lets a few packets through before it drops, so keep talking.
            for rounds in range(1, 11):
                sock.sendall(b"ping\n")
                if not sock.recv(65535):
                    raise ConnectionResetError
        except (TimeoutError, ConnectionResetError) as e:
            print(f"echo of {len(got)}/{len(sent)} bytes, {rounds - 1} more round trips, "
                  f"then {type(e).__name__}: the path blocked the flow")
            return
    print(f"echo of {len(got)}/{len(sent)} bytes and 10 more round trips: the path left the flow alone")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="mode", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--port", type=int, default=443)
    h = sub.add_parser("hello")
    h.add_argument("host")
    h.add_argument("sni")
    h.add_argument("--port", type=int, default=443)
    h.add_argument("--timeout", type=float, default=3.0)
    args = ap.parse_args()
    if args.mode == "serve":
        serve(args.port)
    else:
        hello(args.host, args.sni, args.port, args.timeout)


if __name__ == "__main__":
    main()
