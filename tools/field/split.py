# SPDX-License-Identifier: GPL-3.0-or-later
"""How the box reads a hello that does not come in one piece.

Plain sockets only: every part goes out in its own TCP segment (Nagle off,
a pause between sends). Out-of-order segments, decoys and IP fragments
need raw packets and are not covered.
"""

from common import INNOCENT, client_hello, exchange

TARGET = ("1.1.1.1", 443)
LISTED = "twitter.com"


def records(hello: bytes, cut: int) -> bytes:
    """The same hello in two TLS records, the handshake cut after `cut` bytes."""
    msg = hello[5:]
    head = hello[:3]
    return b"".join(
        head + len(p).to_bytes(2, "big") + p for p in (msg[:cut], msg[cut:])
    )


def variants(sni: str) -> dict[str, bytes | list[bytes]]:
    hello = client_hello(sni)
    at = hello.find(sni.encode()) + 3
    return {
        "whole hello": hello,
        "2 segments, cut after byte 1": [hello[:1], hello[1:]],
        "2 segments, cut inside the SNI": [hello[:at], hello[at:]],
        "50-byte segments": [hello[i : i + 50] for i in range(0, len(hello), 50)],
        "8-byte segments": [hello[i : i + 8] for i in range(0, len(hello), 8)],
        "2 TLS records, cut after byte 1": records(hello, 1),
        "2 TLS records, cut inside the SNI": records(hello, at - 5),
        "2 TLS records in 2 segments": [
            records(hello, at - 5)[:at],
            records(hello, at - 5)[at:],
        ],
    }


def test_split(_server: str | None) -> dict:
    """A split hello to 1.1.1.1:443; the field study saw segments joined and records not."""
    out = {}
    for label, payload in variants(LISTED).items():
        out[f"{LISTED}, {label}"] = exchange(*TARGET, payload)
    out[f"{INNOCENT}, 8-byte segments"] = exchange(
        *TARGET, variants(INNOCENT)["8-byte segments"]
    )
    slow = variants(LISTED)["2 segments, cut inside the SNI"]
    out[f"{LISTED}, 2 segments 3 s apart"] = exchange(*TARGET, slow, gap=3.0)
    return out
