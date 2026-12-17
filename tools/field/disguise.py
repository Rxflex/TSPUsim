# SPDX-License-Identifier: GPL-3.0-or-later
"""Tunnels dressed as TLS or QUIC, as the box sees them.

Reality, SelfSteal, Trojan and ShadowTLS show the box a TLS 1.3
handshake with some name in the SNI, then encrypted records; Hysteria and
TUIC show a QUIC Initial; WireGuard and OpenVPN a UDP flow. This test
plays those flows against server.py: a real TLS 1.3 session with each
kind of name, a QUIC Initial with the same names, and UDP flows. What
the tunnel carries inside cannot matter to the box, so the session
carries a plain download.
"""

import ipaddress
import random
import socket
import ssl
import string
import time

from common import TIMEOUT

TLS_PORT = 47806
UDP_PORT = 47803
TOTAL = 300_000
CHUNK = 1400


def names(server: str) -> dict[str, str | None]:
    """The SNI each kind of tunnel puts in its hello."""
    own = None
    try:
        own = f"{ipaddress.IPv4Address(server)}".replace(".", "-") + ".sslip.io"
    except ValueError:
        own = server  # a host name: that is the server's own name already
    letters = "".join(random.choices(string.ascii_lowercase, k=12))
    return {
        "no SNI": None,
        "example.com": "example.com",
        "www.samsung.com, a Reality target off the list": "www.samsung.com",
        "www.microsoft.com, a Reality target on the list": "www.microsoft.com",
        "dl.google.com, a Reality target on the list": "dl.google.com",
        "the server's own name (SelfSteal)": own,
        "a random name": f"{letters}.com",
    }


def tls_download(server: str, sni: str | None, secs: float = 10) -> str:
    """A TLS 1.3 session that asks for a download; bytes that arrived."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    try:
        raw = socket.create_connection((server, TLS_PORT), timeout=TIMEOUT)
    except OSError as e:
        return f"error: {e.strerror or e}"
    with raw:
        try:
            s = ctx.wrap_socket(raw, server_hostname=sni)
        except TimeoutError:
            return "handshake drop"
        except (ConnectionResetError, ssl.SSLError) as e:
            return f"handshake failed: {e}"
        got = 0
        try:
            s.sendall(f"DL {TOTAL} {CHUNK}\n".encode())
            deadline = time.monotonic() + secs
            while got < TOTAL and time.monotonic() < deadline:
                s.settimeout(max(0.1, deadline - time.monotonic()))
                data = s.recv(65536)
                if not data:
                    break
                got += len(data)
        except (OSError, ssl.SSLError):
            pass
        return f"{got} B ({got // CHUNK} records)"


def udp_flow(server: str, count: int = 40, size: int = 148) -> int:
    """Datagrams echoed back on one flow, one at a time."""
    echoed = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(0.5)
        for _ in range(count):
            s.sendto(random.randbytes(size), (server, UDP_PORT))
            try:
                s.recvfrom(65536)
                echoed += 1
            except TimeoutError:
                pass
    return echoed


def test_disguise(server: str) -> dict:
    """TLS 1.3 downloads and QUIC Initials with Reality, SelfSteal and other names; UDP flows."""
    from quic import initial, send

    out = {}
    kinds = names(server)
    for label, sni in kinds.items():
        out[f"TLS 1.3 download, {label}"] = tls_download(server, sni)
    sni = kinds["www.samsung.com, a Reality target off the list"]
    out["six TLS sessions in a row, www.samsung.com"] = " ".join(
        tls_download(server, sni, secs=2).split()[0] for _ in range(6)
    )
    for label, sni in kinds.items():
        if sni is not None:
            out[f"QUIC v1 Initial, {label}"] = send(
                server, UDP_PORT, initial(sni, "v1")
            )
    out["UDP flow of 40 datagrams, echoed"] = udp_flow(server)
    out["the same from a new source port right after"] = udp_flow(server)
    return out
