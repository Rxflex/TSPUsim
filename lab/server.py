#!/usr/bin/env python3
"""Lab web server: HTTP on 80 and HTTPS on 443 (any SNI), one thread per
connection, so a connection the box left half-open does not stall others.
HTTPS also on 8443, a UDP echo on port 7 for lab/detect.py, and for
lab/bulk.py a TCP sink on port 9 and a TCP source on port 19.

  server.py DIR CERT KEY
"""
import functools
import socket
import http.server
import ssl
import sys
import threading


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def serve(port: int, root: str, tls: ssl.SSLContext | None) -> None:
    handler = functools.partial(Quiet, directory=root)
    httpd = http.server.ThreadingHTTPServer(("0.0.0.0", port), handler)
    if tls:
        httpd.socket = tls.wrap_socket(httpd.socket, server_side=True, do_handshake_on_connect=False)
    httpd.serve_forever()


def echo(port: int) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", port))
    while True:
        data, peer = sock.recvfrom(65535)
        sock.sendto(data, peer)


def bulk(port: int, handle) -> None:
    sock = socket.create_server(("0.0.0.0", port), reuse_port=True)
    while True:
        conn, _ = sock.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


def sink(conn: socket.socket) -> None:
    with conn:
        while conn.recv(65536):
            pass


def source(conn: socket.socket) -> None:
    chunk = bytes(65536)
    with conn:
        try:
            while True:
                conn.sendall(chunk)
        except OSError:
            pass


def main() -> None:
    root, cert, key = sys.argv[1:4]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    threading.Thread(target=serve, args=(80, root, None), daemon=True).start()
    threading.Thread(target=echo, args=(7,), daemon=True).start()
    threading.Thread(target=bulk, args=(9, sink), daemon=True).start()
    threading.Thread(target=bulk, args=(19, source), daemon=True).start()
    threading.Thread(target=serve, args=(8443, root, ctx), daemon=True).start()
    serve(443, root, ctx)


if __name__ == "__main__":
    main()
