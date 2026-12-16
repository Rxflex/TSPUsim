#!/usr/bin/env python3
"""QUIC probes for the lab, built on aioquic (pip install aioquic).

  quic.py serve CERT KEY [--port 443]
  quic.py hello HOST SNI [--port 443] [--fake SNI] [--repeats N]

`hello` runs a real QUIC v1 handshake with the given SNI and reports
whether it completed. `--fake` first sends N decoy Initials with another
SNI from the same UDP port, as zapret-discord-youtube does with
`fake:blob=quic_google:repeats=6`; a DPI that settles a flow on its first
Initial then lets the real one through.
"""
import argparse
import asyncio
import socket
import time

from aioquic.asyncio import connect, serve
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection

ALPN = ["hq-interop"]


def decoy_initials(sni: str, host: str, port: int) -> list[bytes]:
    """Genuine client Initials for `sni`, with a fresh connection ID. A
    post-quantum ClientHello needs more than one packet."""
    config = QuicConfiguration(is_client=True, alpn_protocols=ALPN, server_name=sni)
    conn = QuicConnection(configuration=config)
    conn.connect((host, port), now=time.time())
    return [data for data, _ in conn.datagrams_to_send(now=time.time())]


async def hello(host: str, sni: str, port: int, fake: str | None, repeats: int, timeout: float) -> None:
    local_port = 0
    if fake:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("0.0.0.0", 0))
        local_port = sock.getsockname()[1]
        for _ in range(repeats):
            for datagram in decoy_initials(fake, host, port):
                sock.sendto(datagram, (host, port))
        sock.close()
    config = QuicConfiguration(is_client=True, alpn_protocols=ALPN, server_name=sni, verify_mode=0)
    try:
        async with asyncio.timeout(timeout):
            async with connect(host, port, configuration=config, local_port=local_port) as client:
                await client.ping()
        print(f"QUIC handshake with SNI {sni} completed")
    except TimeoutError:
        print(f"QUIC handshake with SNI {sni} timed out: the path dropped it")


async def run_server(cert: str, key: str, port: int) -> None:
    config = QuicConfiguration(is_client=False, alpn_protocols=ALPN)
    config.load_cert_chain(cert, key)
    await serve("0.0.0.0", port, configuration=config)
    await asyncio.Future()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="mode", required=True)
    s = sub.add_parser("serve")
    s.add_argument("cert")
    s.add_argument("key")
    s.add_argument("--port", type=int, default=443)
    h = sub.add_parser("hello")
    h.add_argument("host")
    h.add_argument("sni")
    h.add_argument("--port", type=int, default=443)
    h.add_argument("--fake")
    h.add_argument("--repeats", type=int, default=6)
    h.add_argument("--timeout", type=float, default=3.0)
    args = ap.parse_args()
    if args.mode == "serve":
        asyncio.run(run_server(args.cert, args.key, args.port))
    else:
        asyncio.run(hello(args.host, args.sni, args.port, args.fake, args.repeats, args.timeout))


if __name__ == "__main__":
    main()
