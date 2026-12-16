#!/usr/bin/env python3
"""Lab web server: HTTP on 80 and HTTPS on 443 (any SNI), one thread per
connection, so a connection the box left half-open does not stall others.

  server.py DIR CERT KEY
"""
import functools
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


def main() -> None:
    root, cert, key = sys.argv[1:4]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    threading.Thread(target=serve, args=(80, root, None), daemon=True).start()
    serve(443, root, ctx)


if __name__ == "__main__":
    main()
