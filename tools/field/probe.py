#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Field probes for the ТСПУ, run from a line inside Russia.

Repeats the core tests of docs/field-study against public services and a
server of your own outside Russia that runs server.py. Prints a Markdown
report; --json also writes the raw results. Standard library only.

  probe.py --server <your server> [--only sni,ports,host,flag,freeze,dns,addr]

Every test is a pair: a listed name next to an innocent one. "ok" means the
other end answered, "drop" means silence until the timeout, "reset" means
an RST came back.
"""

import argparse
import json
import os
import random
import socket
import ssl
import struct
import time

TIMEOUT = 6.0
INNOCENT = "example.com"
SNI_NAMES = [
    INNOCENT,
    "twitter.com",
    "api.twitter.com",
    "TWITTER.COM",
    "wwwtwitter.com",
    "twitter.com.example.org",
    "instagram.com",
    "facebook.com",
    "linkedin.com",
    "discord.com",
    "discord.gg",
    "t.me",
    "telegram.org",
    "rutracker.org",
    "meduza.io",
    "nordvpn.com",
    "proton.me",
    "torproject.org",
    "speedtest.net",
    "rr1---sn-abc.googlevideo.com",
    "googlevideo.com",
    "youtube.com",
    "www.google.com",
    "github.com",
    "chatgpt.com",
    "claude.ai",
    "vk.com",
]
BORROWED = [
    INNOCENT,
    "vk.com",
    "www.google.com",
    "www.microsoft.com",
    "dl.google.com",
    "www.samsung.com",
]
PORTS = [443, 8443, 47801, 80]
TELEGRAM = ["149.154.167.50", "149.154.175.50", "91.108.56.130"]


def client_hello(sni: str) -> bytes:
    """The ClientHello this machine's OpenSSL sends for `sni`."""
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


def exchange(host: str, port: int, payload: bytes) -> str:
    """Sends `payload` on a fresh connection; ok once any reply arrives."""
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as s:
            s.settimeout(TIMEOUT)
            s.sendall(payload)
            return "ok" if s.recv(65536) else "closed"
    except TimeoutError:
        return "drop"
    except ConnectionResetError:
        return "reset"
    except OSError as e:
        return f"error: {e.strerror or e}"


def connects(host: str, port: int) -> str:
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT):
            return "ok"
    except TimeoutError:
        return "drop"
    except OSError as e:
        return f"error: {e.strerror or e}"


def test_sni(_server: str | None) -> dict:
    """The SNI list, towards 1.1.1.1 so only the name decides."""
    return {name: exchange("1.1.1.1", 443, client_hello(name)) for name in SNI_NAMES}


def test_ports(server: str) -> dict:
    """Which server ports the SNI list covers (your server echoes the hello)."""
    out = {}
    for port in PORTS:
        for name in (INNOCENT, "twitter.com"):
            hello = client_hello(name)
            out[f"{name} on {port}"] = exchange(server, port, hello)
    return out


def test_host(server: str) -> dict:
    """The HTTP Host list and its known gaps, on port 80."""
    variants = {
        "Host example.com": "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "Host twitter.com": "GET / HTTP/1.1\r\nHost: twitter.com\r\n\r\n",
        "host:twitter.com (case, no space)": "GET / HTTP/1.1\r\nhost:twitter.com\r\n\r\n",
        "two Host headers": "GET / HTTP/1.1\r\nHost: example.com\r\nHost: twitter.com\r\n\r\n",
        "lowercase method": "get / HTTP/1.1\r\nHost: twitter.com\r\n\r\n",
        "Host twitter.com on 8443": None,
    }
    out = {}
    for label, request in variants.items():
        if request is None:
            data = variants["Host twitter.com"].encode()
            out[label] = exchange(server, 8443, data)
        else:
            out[label] = exchange(server, 80, request.encode())
    return out


def test_flag(server: str) -> dict:
    """Random first payloads, one flow after another, to one server port."""
    rng = random.Random(7)
    pattern = []
    for _ in range(8):
        data = bytes(rng.randrange(256) for _ in range(400))
        pattern.append("." if exchange(server, 47805, data) == "ok" else "D")
        time.sleep(0.3)
    short = [exchange(server, 47804, os.urandom(60)) for _ in range(5)]
    return {
        "400 B random, 8 flows to one port": " ".join(pattern),
        "60 B random, 5 flows": " ".join(short),
    }


def download(server: str, chunk: int, total: int = 300_000, secs: float = 10) -> int:
    got = 0
    try:
        with socket.create_connection((server, 47802), timeout=TIMEOUT) as s:
            s.sendall(f"DL {total} {chunk}\n".encode())
            deadline = time.monotonic() + secs
            while got < total and time.monotonic() < deadline:
                s.settimeout(max(0.1, deadline - time.monotonic()))
                data = s.recv(65536)
                if not data:
                    break
                got += len(data)
    except OSError:
        pass
    return got


def test_freeze(server: str) -> dict:
    """Bytes a 300 KB download delivers in 10 s, by segment size."""
    return {
        f"download in {c} B writes": f"{download(server, c)} of 300000 B"
        for c in (1400, 300)
    }


def dns_query(resolver: str, name: str) -> str:
    qid = random.randrange(65536)
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    q += (
        b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
        + b"\0"
        + struct.pack(">HH", 1, 1)
    )
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(TIMEOUT)
        try:
            s.sendto(q, (resolver, 53))
            r, _ = s.recvfrom(4096)
        except TimeoutError:
            return "drop"
    answers, pos, ips = struct.unpack(">H", r[6:8])[0], len(q), []
    for _ in range(answers):
        pos += 2 if r[pos] & 0xC0 == 0xC0 else r.index(b"\0", pos) + 1 - pos
        rtype, _, _, rdlen = struct.unpack(">HHIH", r[pos : pos + 10])
        if rtype == 1:
            ips.append(socket.inet_ntoa(r[pos + 10 : pos + 14]))
        pos += 10 + rdlen
    return ", ".join(ips) or "no A records"


def test_dns(_server: str | None) -> dict:
    return {
        f"{n} via 8.8.8.8": dns_query("8.8.8.8", n)
        for n in ("twitter.com", "rutracker.org", INNOCENT)
    }


def test_addr(server: str | None) -> dict:
    """Address blocks, and borrowed names towards your (foreign) server."""
    out = {f"Telegram {ip}:443": connects(ip, 443) for ip in TELEGRAM}
    if server:
        for name in BORROWED:
            hello = client_hello(name)
            out[f"SNI {name} to your server :443"] = exchange(server, 443, hello)
    return out


TESTS = {
    "sni": test_sni,
    "ports": test_ports,
    "host": test_host,
    "flag": test_flag,
    "freeze": test_freeze,
    "dns": test_dns,
    "addr": test_addr,
}
NEEDS_SERVER = {"ports", "host", "flag", "freeze"}


def main() -> None:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--server",
        default=os.environ.get("TSPU_PROBE_SERVER"),
        help="your server running server.py",
    )
    ap.add_argument("--only", default=",".join(TESTS), help="comma-separated tests")
    ap.add_argument("--json", help="also write raw results here")
    args = ap.parse_args()
    results = {}
    for name in args.only.split(","):
        if name in NEEDS_SERVER and not args.server:
            print(f"skipping {name}: needs --server")
            continue
        print(
            f"\n## {name}\n\n{(TESTS[name].__doc__ or '').strip()}\n\n| Probe | Result |\n|---|---|",
            flush=True,
        )
        results[name] = TESTS[name](args.server)
        for probe, result in results[name].items():
            print(f"| {probe} | {result} |", flush=True)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(
                {"when": time.strftime("%Y-%m-%d %H:%M %Z"), "results": results},
                f,
                indent=2,
            )


if __name__ == "__main__":
    main()
