# SPDX-License-Identifier: GPL-3.0-or-later
"""Helpers shared by the field probes: hellos and one-shot exchanges."""

import socket
import ssl
import time

TIMEOUT = 6.0
INNOCENT = "example.com"


def client_hello(sni: str) -> bytes:
    """The ClientHello record this machine's OpenSSL sends for `sni`."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(inc, out, server_hostname=sni)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def exchange(
    host: str, port: int, payload: bytes | list[bytes], gap: float = 0.05
) -> str:
    """Sends `payload` on a fresh connection; ok once any reply arrives.

    A list is sent part by part, each in its own TCP segment, `gap`
    seconds apart.
    """
    parts = payload if isinstance(payload, list) else [payload]
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as s:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.settimeout(TIMEOUT)
            for i, part in enumerate(parts):
                if i:
                    time.sleep(gap)
                s.sendall(part)
            return "ok" if s.recv(65536) else "closed"
    except TimeoutError:
        return "drop"
    except ConnectionResetError:
        return "reset"
    except OSError as e:
        return f"error: {e.strerror or e}"


def connects(host: str, port: int) -> str:
    """Whether a TCP handshake completes."""
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT):
            return "ok"
    except TimeoutError:
        return "drop"
    except OSError as e:
        return f"error: {e.strerror or e}"
