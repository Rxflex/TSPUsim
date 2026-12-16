# Measurements from a Russian datacenter, December 2026

One afternoon of probing from a VPS in a Russian datacenter, on
16 December 2026. The results are in `profiles/datacenter-2026.toml`; this
page says how each was measured and what it does and does not show. It is
one vantage point and one operator, and most numbers come from a handful of
connections.

## Vantage point

The VPS sits in a datacenter whose latency to Yandex (10–12 ms) and to
1.1.1.1 (13 ms, seven hops) points to Saint Petersburg rather than Moscow.
Blocked names fail at the third hop: the box sits between the
provider's private edge and its first public router. IPv6 did not work on
the VPS, so everything here is IPv4.

Tools: curl and OpenSSL for ordinary clients, Python sockets for crafted
payloads, scapy for hand-built segments with chosen TTLs, aioquic for QUIC,
tcpdump on the VPS to see what left and what came back, and mtr for the
path.

## Results

### SNI and HTTP Host

| Test | Result |
|---|---|
| ClientHello with a listed SNI to 1.1.1.1 | the hello and every retransmission vanish; no RST, no reply |
| Listed names | `twitter.com`, `x.com`, `instagram.com`, `rutracker.org`, `hetzner.com` and their subdomains (`api.twitter.com`, `www.hetzner.com`, the Hetzner speed test hosts) |
| Not listed | `example.com`, `wwwtwitter.com`, `hetzner.de`, OVH, Vultr, DigitalOcean and Selectel names |
| Hello without SNI to the same address | passes |
| New connection right after a blocked one | passes: no residual block on the address pair |
| `Host: twitter.com` over plain HTTP on port 80 | dropped the same way |
| Small TLS 1.2 hello with a listed SNI | dropped |

`wwwtwitter.com` passing and `api.twitter.com` failing means the list matches
by domain suffix. The silent drop differs from the RST/ACK rewrite that IMC
2022 measured on residential lines.

### Splitting the hello

| Test | Result |
|---|---|
| Hello split into 2, 3 or many TCP segments | blocked |
| Segments sent 3, 8 and 20 s apart | blocked |
| Hello split into two TLS records (cut at byte 1, or inside the SNI) | passes |
| Decoy hello for `example.com` with TTL 3–6, then the real hello with the same sequence number | passes |
| The same decoy with TTL 1–2 | blocked |

The box joins TCP segments but does not join TLS records. A decoy that
reaches the box and dies before the server settles the flow: the first
hello decides. TTL 1–2 expires before the box, so it never sees the decoy.
In the profile: `reassembly_bytes` and `decide_on = "first-hello"`.

### QUIC

Initials with a listed SNI time out; `example.com` and `www.youtube.com`
complete the handshake. The list is the same as for TCP.

### Payloads without a known protocol

Crafted first payloads to a Vultr server on port 80, eight connections each
unless noted. A drop means the server never acknowledged the segment and
the retransmissions vanished too.

| First payload | Dropped |
|---|---|
| random, 100 B | 6 of 8 |
| random, 411 B | 4 of 8 |
| random, 600 B | 3 of 8, then 2 of 8 |
| random, 1200 B | 6 of 8 |
| `abcdef` then random | 6 of 8 |
| zeros | 0 of 8 |
| `GET` or `POST` request line then random | 0 of 8 |
| half printable, base64 | 0 of 8 |
| `16 03 01` (TLS handshake header) then random | 8 of 8 |
| `17 03 03` (TLS application data header) then random | 0 of 8 |
| ordinary `GET` | 0 of 8 |

About half the random payloads are dropped with no visible pattern by size,
so the profile uses `share = 0.5` with `min_len = 100`. Six printable bytes
at the start did not help, unlike in China (Wu et al. 2023), so the model
no longer exempts them. A request line did help even with garbage after it.
A record that claims to be a TLS handshake and is not one is always
dropped, while application data passes: the box reads the TLS header and
gives up only on a broken hello. The profile adds a `bad-handshake` rule.

### Foreign hosting

| Server | Result |
|---|---|
| Vultr, Frankfurt | a download stopped after 24,923 bytes of server payload; no RST, the connection hung |
| OVH (`proof.ovh.net`) | TCP connects on 80 and 443; no payload passes either way |
| Hetzner | passes with names other than `hetzner.com` |
| Cloudflare, Selectel | pass |

The Vultr freeze is a single download; the threshold is taken as measured
and may differ per provider. The OVH address behaves like a ban that keeps
the handshake: the new `drop-payload` action.

### Not seen

Six and eight parallel hellos with one SNI from curl and OpenSSL to a
Russian speed test server did not freeze it. Either the burst rule does not
run on this line or it looks only at browser fingerprints, so the profile
has no `hello-burst` rule.

## Not measured

These need a foreign server under our control and were left out:

- WireGuard, OpenVPN and random payloads over UDP;
- the freeze threshold on more providers, and whether it counts bytes or
  packets;
- ECH, and handshake bursts with a browser fingerprint.

## What changed in the model

- `fully-encrypted` no longer exempts six printable bytes at the start.
- An HTTP request line is recognised even when the headers after it do not
  parse.
- The `bad-handshake` protocol: a TLS handshake record with no readable
  ClientHello.
- The `drop-payload` action.
- `profiles/datacenter-2026.toml`.
