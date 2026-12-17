# SPDX-License-Identifier: GPL-3.0-or-later
"""Probes that need hand-built packets: out-of-order segments, low-TTL
decoys and IP fragments. Needs root and scapy (pip install scapy).

The kernel knows nothing of these connections and would answer the
server's SYN/ACK with an RST, so while the test runs an iptables rule drops
outgoing RSTs from source ports 61000-61999; it is removed afterwards.
"""

import os
import random
import socket
import subprocess
import time

from common import INNOCENT, TIMEOUT, client_hello

PORTS = (61000, 61999)
RST_RULE = [
    "OUTPUT",
    "-p",
    "tcp",
    "--tcp-flags",
    "RST",
    "RST",
    "--sport",
    f"{PORTS[0]}:{PORTS[1]}",
    "-j",
    "DROP",
]
LISTED = "twitter.com"


def source_for(dst: str) -> str:
    """The address the kernel would send from towards `dst`; scapy can pick
    another one on hosts with several addresses on an interface."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((dst, 9))
        return s.getsockname()[0]


class RawFlow:
    """One TCP connection driven packet by packet."""

    def __init__(self, dst: str, dport: int):
        from scapy.all import IP, TCP, AsyncSniffer, sr1

        self.IP, self.TCP = IP, TCP
        self.dst, self.dport = dst, dport
        self.src = source_for(dst)
        self.sport = random.randint(*PORTS)
        self.seq = random.randrange(1 << 32)
        bpf = f"tcp and src host {dst} and src port {dport} and dst port {self.sport}"
        # Results of a running sniffer only appear on stop(): collect them here.
        self.seen = []
        self.sniffer = AsyncSniffer(filter=bpf, store=False, prn=self.seen.append)
        self.sniffer.start()
        time.sleep(1)
        syn = IP(src=self.src, dst=dst) / TCP(
            sport=self.sport, dport=dport, flags="S", seq=self.seq
        )
        reply = sr1(syn, timeout=3, verbose=False)
        if reply is None or not reply.haslayer(TCP) or reply[TCP].flags & 0x12 != 0x12:
            self.sniffer.stop()
            raise ConnectionError("no SYN/ACK")
        self.seq += 1
        self.ack = reply[TCP].seq + 1
        self.segment(b"", 0)

    def packet(self, payload: bytes, offset: int, ttl: int = 64, flags: str = "A"):
        tcp = self.TCP(
            sport=self.sport,
            dport=self.dport,
            flags=flags,
            seq=self.seq + offset,
            ack=self.ack,
        )
        return self.IP(src=self.src, dst=self.dst, ttl=ttl) / tcp / payload

    def segment(self, payload: bytes, offset: int, ttl: int = 64) -> None:
        from scapy.all import send

        flags = "PA" if payload else "A"
        send(self.packet(payload, offset, ttl, flags), verbose=False)

    def stream(self, payload: bytes, ttl: int = 64, size: int = 1200) -> None:
        """Sends `payload` from the start of the stream in segments of `size`."""
        for at in range(0, len(payload), size):
            self.segment(payload[at : at + size], at, ttl)

    def fragments(self, payload: bytes, size: int) -> None:
        from scapy.all import fragment, send

        for frag in fragment(self.packet(payload, 0, flags="PA"), fragsize=size):
            send(frag, verbose=False)

    def outcome(self) -> str:
        """ok once the server sends data, reset on RST, drop on silence."""
        deadline = time.monotonic() + TIMEOUT
        while time.monotonic() < deadline:
            for p in list(self.seen):
                tcp = p[self.TCP]
                if tcp.flags & 0x04:
                    return self.close("reset")
                if len(tcp.payload) > 0 or tcp.flags & 0x01:
                    return self.close("ok")
            time.sleep(0.2)
        return self.close("drop")

    def close(self, result: str) -> str:
        from scapy.all import send

        send(self.packet(b"", 0, flags="R"), verbose=False)
        self.sniffer.stop()
        return result


def attempt(dst: str, dport: int, steps) -> str:
    try:
        flow = RawFlow(dst, dport)
    except ConnectionError as e:
        return f"error: {e}"
    steps(flow)
    return flow.outcome()


def out_of_order(hello: bytes):
    cut = len(hello) // 2

    def steps(f: RawFlow) -> None:
        f.segment(hello[cut:], cut)
        time.sleep(0.1)
        f.segment(hello[:cut], 0)

    return steps


def decoy(real: bytes, ttl: int):
    fake = client_hello(INNOCENT)

    def steps(f: RawFlow) -> None:
        f.stream(fake, ttl=ttl)
        time.sleep(0.1)
        f.stream(real)

    return steps


def hops(dst: str, dport: int) -> int | None:
    """TTL at which a SYN first reaches `dst`; hop addresses are not kept."""
    from scapy.all import ICMP, IP, TCP, sr1

    src = source_for(dst)
    for ttl in range(1, 31):
        syn = IP(src=src, dst=dst, ttl=ttl) / TCP(
            sport=random.randint(*PORTS), dport=dport, flags="S"
        )
        reply = sr1(syn, timeout=2, verbose=False)
        if reply is not None and reply.haslayer(TCP) and not reply.haslayer(ICMP):
            return ttl
    return None


def test_raw(server: str | None) -> dict:
    """Out-of-order segments and low-TTL decoys to 1.1.1.1:443; IP fragments to your server :443."""
    if os.geteuid() != 0:
        return {"skipped": "needs root"}
    try:
        import scapy.all  # noqa: F401
    except ImportError:
        return {"skipped": "needs scapy (pip install scapy)"}
    subprocess.run(["iptables", "-I", *RST_RULE], check=True)
    try:
        return run_raw(server)
    finally:
        subprocess.run(["iptables", "-D", *RST_RULE], check=False)


def run_raw(server: str | None) -> dict:
    out = {}
    target = ("1.1.1.1", 443)
    for sni in (INNOCENT, LISTED):
        out[f"{sni}, halves out of order"] = attempt(
            *target, out_of_order(client_hello(sni))
        )
    distance = hops(*target)
    out["hops to 1.1.1.1"] = str(distance)
    real = client_hello(LISTED)
    for ttl in range(1, min(distance or 8, 8)):
        out[f"{LISTED} after an {INNOCENT} decoy with TTL {ttl}"] = attempt(
            *target, decoy(real, ttl)
        )
    if server:
        for sni in (INNOCENT, LISTED):
            hello = client_hello(sni)
            for size in (96, 296, 600):
                label = f"{sni} in {size}-byte IP fragments to your server :443"
                out[label] = attempt(
                    server, 443, lambda f, h=hello, s=size: f.fragments(h, s)
                )
    return out
