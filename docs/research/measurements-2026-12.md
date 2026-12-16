# Measurements from a Russian datacenter, December 2026

One afternoon of probing from a VPS in a Russian datacenter, on
16 December 2026, towards public services and towards a server of ours at
OVH in France. The results are in `profiles/datacenter-2026.toml`; this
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
| `16 03 01` (TLS handshake header) then random, port 80 | 8 of 8 |
| `17 03 03` (TLS application data header) then random | 0 of 8 |
| ordinary `GET` | 0 of 8 |

About half the random payloads are dropped with no visible pattern by size,
so the profile uses `share = 0.5` with `min_len = 100`; our own server on
a high port gave the same, 6 of 8 at 100 and at 400 bytes. Six printable
bytes at the start did not help, unlike in China (Wu et al. 2023), so the
model no longer exempts them. A request line did help even with garbage
after it.

The TLS case needed a second look. Six tries each, to both servers:

| First payload | Port 80 | Port 443 | High port |
|---|---|---|---|
| whole handshake record, body not a ClientHello | 6 of 6, both servers | 0 of 6 | 0 of 6 |
| handshake header with a length longer than the segment | 0 of 6 | | 0 of 6 |
| handshake record that says ClientHello, garbage inside | 0 of 6 | | 0 of 6 |

So the box drops a whole, readable handshake record that is not a
ClientHello, and only on port 80. A record it cannot finish reading, or a
hello it cannot parse, passes. The profile has a `bad-handshake` rule
limited to port 80.

### Foreign hosting

| Server | Result |
|---|---|
| Vultr, Frankfurt | a download stopped after 24,923 bytes of server payload; no RST, the connection hung |
| our server at OVH, France | every flow froze after about 25 packets with data, see below |
| OVH (`proof.ovh.net`) | TCP connects on 80 and 443; no payload passes either way |
| Hetzner | passes with names other than `hetzner.com` |
| Cloudflare, Selectel | pass |

The `proof.ovh.net` address behaves like a ban that keeps the handshake:
the new `drop-payload` action.

### What the freeze counts

On our OVH server we could choose the packet sizes, with GRO off on the VPS
so that the capture showed packets as they arrived.

| Flow | What got through |
|---|---|
| download in 1,446-byte segments | the request, then 24 segments (34,704 bytes) |
| download in 275-byte segments | the request, then 24 segments (6,600 bytes) |
| upload of 1,400-byte packets, server silent | the request and 24 packets (33,618 bytes) |
| upload of 300-byte packets, server silent | the request and 24 packets (7,218 bytes) |
| upload with a reply to every packet | 12 packets each way |
| UDP datagrams with an echo, high port | 12 each way, then nothing |

The box counts packets that carry data, in both directions together, and
lets about 25 through whatever their size; then both directions go silent,
TCP and UDP alike, with no RST. Pure ACKs do not seem to count. The Vultr
download was not captured; its 24,923 bytes would be 24 segments of
about 1,040 bytes, so it may be the same count. In the profile:
`freeze-after` with `packets = 25` and `direction = "both"`.

### VPN handshakes over UDP

To three UDP ports of our server (a high port, 51821 and 1194), each tried
three times, with the server answering in kind:

| Exchange | Result |
|---|---|
| WireGuard initiation (148 bytes, type 1) and response (92 bytes, type 2), then 8 transport packets | passes |
| OpenVPN hard reset v2 and server reset, then 8 data packets | passes |
| AmneziaWG-style initiation with a random header | passes |
| random datagrams of 100 and 600 bytes | pass |
| OpenVPN hard reset over TCP | passes |

On this line nothing blocks VPN handshakes by signature, so the profile
has no `vpn-handshake` rule. Residential and mobile lines may differ.

### Not seen

Six and eight parallel hellos with one SNI from curl and OpenSSL to a
Russian speed test server did not freeze it. Either the burst rule does not
run on this line or it looks only at browser fingerprints, so the profile
has no `hello-burst` rule.

## Not measured

These need a foreign server under our control and were left out:

- the freeze on more providers, and which networks it covers;
- ECH, and handshake bursts with a browser fingerprint;
- the same tests from a residential or mobile line.

## What changed in the model

- `fully-encrypted` no longer exempts six printable bytes at the start.
- An HTTP request line is recognised even when the headers after it do not
  parse.
- The `bad-handshake` protocol: a TLS handshake record with no readable
  ClientHello.
- The `drop-payload` action.
- `direction` on `freeze-after`, and its packet budget counts only packets
  with data.
- `profiles/datacenter-2026.toml`.
