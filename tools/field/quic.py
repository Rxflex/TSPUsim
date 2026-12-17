# SPDX-License-Identifier: GPL-3.0-or-later
"""QUIC client Initials built by hand, for v1, v2 and draft-29.

The hello inside is a minimal TLS 1.3 ClientHello; the box only needs to
decrypt the Initial and read its SNI. Needs the `cryptography` package for
AES; the rest is the standard library.
"""

import hashlib
import hmac
import os
import socket

from common import INNOCENT, TIMEOUT

VERSIONS = {
    "v1": (0x00000001, "38762cf7f55934b34d179ae6a4c80cadccbb7f0a", "quic", 0x0),
    "v2": (0x6B3343CF, "0dede3def700a6db819381be6e269dcbf9bd2ed9", "quicv2", 0x1),
    "draft-29": (0xFF00001D, "afbfec289993d24c9e9786f19c6111e04390a899", "quic", 0x0),
}


def _expand_label(secret: bytes, label: str, length: int) -> bytes:
    full = b"tls13 " + label.encode()
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + b"\0"
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(secret, block + info + bytes([i]), hashlib.sha256).digest()
        out, i = out + block, i + 1
    return out[:length]


def _ext(kind: int, data: bytes) -> bytes:
    return kind.to_bytes(2, "big") + len(data).to_bytes(2, "big") + data


def _vec(data: bytes, size: int = 2) -> bytes:
    return len(data).to_bytes(size, "big") + data


def hello(sni: str, scid: bytes, draft: bool) -> bytes:
    """A TLS 1.3 ClientHello handshake message for QUIC."""
    name = sni.encode()
    params = (
        bytes([0x0F, len(scid)]) + scid + bytes([0x04, 0x04, 0x80, 0x10, 0x00, 0x00])
    )
    exts = b"".join(
        [
            _ext(0x0000, _vec(b"\0" + _vec(name))),
            _ext(0x000A, _vec(b"\x00\x1d")),
            _ext(0x000D, _vec(b"\x04\x03\x08\x04\x04\x01")),
            _ext(0x0010, _vec(b"\x02h3")),
            _ext(0x0033, _vec(b"\x00\x1d" + _vec(os.urandom(32)))),
            _ext(0x002D, b"\x01\x01"),
            _ext(0x002B, b"\x02\x03\x04"),
            _ext(0xFFA5 if draft else 0x0039, params),
        ]
    )
    body = (
        b"\x03\x03"
        + os.urandom(32)
        + b"\0"
        + _vec(b"\x13\x01\x13\x02\x13\x03")
        + b"\x01\x00"
    )
    body += _vec(exts)
    return b"\x01" + len(body).to_bytes(3, "big") + body


def initial(sni: str, version: str) -> bytes:
    """One 1200-byte client Initial carrying a hello for `sni`."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    number, salt, prefix, kind = VERSIONS[version]
    dcid, scid = os.urandom(8), os.urandom(8)
    secret = hmac.new(bytes.fromhex(salt), dcid, hashlib.sha256).digest()
    client = _expand_label(secret, "client in", 32)
    key = _expand_label(client, f"{prefix} key", 16)
    iv = _expand_label(client, f"{prefix} iv", 12)
    hp = _expand_label(client, f"{prefix} hp", 16)
    crypto = hello(sni, scid, version == "draft-29")
    frame = b"\x06\x00" + (0x4000 | len(crypto)).to_bytes(2, "big") + crypto
    head_len = 1 + 4 + 1 + 8 + 1 + 8 + 1 + 2 + 4
    payload = frame + b"\0" * (1200 - head_len - 16 - len(frame))
    first = 0xC0 | (kind << 4) | 0x03
    length = (0x4000 | (4 + len(payload) + 16)).to_bytes(2, "big")
    header = (
        bytes([first])
        + number.to_bytes(4, "big")
        + _vec(dcid, 1)
        + _vec(scid, 1)
        + b"\0"
    )
    header += length + b"\0\0\0\0"
    sealed = AESGCM(key).encrypt(iv, payload, header)
    enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask = enc.update(sealed[:16]) + enc.finalize()
    masked = bytearray(header)
    masked[0] ^= mask[0] & 0x0F
    for i in range(4):
        masked[-4 + i] ^= mask[1 + i]
    return bytes(masked) + sealed


def send(host: str, port: int, datagram: bytes) -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(TIMEOUT)
        s.sendto(datagram, (host, port))
        try:
            s.recvfrom(65536)
            return "ok"
        except TimeoutError:
            return "drop"


def test_quic(server: str | None) -> dict:
    """QUIC Initials with a listed and an innocent SNI, by version and port."""
    try:
        import cryptography  # noqa: F401
    except ImportError:
        return {"skipped": "needs the cryptography package (pip install cryptography)"}
    targets = [("1.1.1.1", 443)] + ([(server, 47803)] if server else [])
    out = {}
    for host, port in targets:
        where = "1.1.1.1:443" if host == "1.1.1.1" else f"your server :{port}"
        for version in VERSIONS:
            for sni in (INNOCENT, "twitter.com"):
                out[f"{version} {sni} to {where}"] = send(
                    host, port, initial(sni, version)
                )
    return out
