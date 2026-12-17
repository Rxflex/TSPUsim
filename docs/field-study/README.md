# Field study: the ТСПУ from a Russian datacenter, December 2026

*[Русская версия](README.ru.md)*

This folder is a complete write-up of what one ТСПУ box did to our traffic
on 16 December 2026. We probed it from a VPS in a Russian datacenter,
towards public services and towards a server of ours at OVH in France that
we could watch from both ends. Every rule in
[`profiles/datacenter-2026.toml`](../../profiles/datacenter-2026.toml)
points back to a section here.

It is one vantage point, one operator and one day. Residential and mobile
lines get other rules (see [tspu-2026.md](../research/tspu-2026.md) and
[community-reports.md](../research/community-reports.md)), and the lists
change from week to week. Read the numbers as "this is what the box did",
not "this is what every box does".

## Pages

| Page | What it covers |
|---|---|
| [blocking.md](blocking.md) | The name lists: SNI on 443, TLS on port 80, HTTP Host, QUIC, YouTube, ECH; how names are matched; the full tables of what was blocked and what passed |
| [parsing.md](parsing.md) | How the box reads a flow: TCP reassembly, TLS records, decoys, IP fragments, which packet it drops, how long a block lasts, how deep it looks, connection tracking, where it sits on the path |
| [classifier.md](classifier.md) | Traffic without a name: the random-payload flag per server port, broken handshakes, VPN protocols, SSH, Tor, handshake bursts |
| [hosting.md](hosting.md) | Rules that depend on the server's network: the 25-packet freeze and the names that lift it, borrowed names, what Reality, SelfSteal and VPN tunnels run into, a server whose data never passes |
| [addresses.md](addresses.md) | Address blocks (Telegram), DNS, DoT and DoH |

## What the box does, in one table

| Behaviour | Where it applies | Reaction | Profile rule |
|---|---|---|---|
| Listed SNI in a TLS ClientHello | TCP, server port 443 only | the flow goes silent both ways | `sni-block`, `googlevideo` |
| Any TLS ClientHello | TCP, server port 80 | silent drop | `tls-on-80` |
| A whole handshake record that is not a ClientHello | TCP, server port 80 | silent drop | `bad-handshake` |
| Listed HTTP `Host` in the first request | TCP, server port 80 | silent drop | `host-block` |
| Listed SNI in a QUIC v1 or draft-29 Initial | UDP, any port | silent drop | `quic-sni` |
| YouTube names | towards Google addresses only | silent drop | `youtube-google` |
| ECH offered with `cloudflare-ech.com` as outer name | towards Cloudflare | silent drop | `ech` |
| Popular Russian and Western names | towards foreign hosting (Hetzner, Vultr, OVH), any port, TLS and QUIC | silent drop | `sni-address`, `sni-address-apex` |
| Random-looking first payload of 100 B or more | any server, any port, both ways | the third and later such flows to one server port within seconds are dropped; the port stays flagged for 30–60 s | `fully-encrypted` |
| About 25 packets with data | flows opened from inside to foreign hosting, unless the SNI or Host is on a case-sensitive spare list (`*.samsung.com`, `www.nvidia.com`, `wikipedia.org`…) | both directions go silent, no RST | `freeze-25` |
| Handshake passes, data never does | one OVH address | every packet with data dropped | `data-ban` |
| Telegram data centres | all TCP ports | SYN times out, ping works | `telegram` |
| DNS, DoT, DoH | everywhere | untouched | none |
| WireGuard, OpenVPN, AmneziaWG, SSH | UDP and TCP | untouched | none |

The box never answered: no RST, no ICMP, no block page. Every reaction was
a silent drop. That is the main difference from the residential lines
measured in 2022, where the box rewrote the server's reply into an RST.

## Vantage points

- **Inside:** a VPS in a Russian datacenter. Latency to Yandex (10–12 ms)
  and to 1.1.1.1 (13 ms, seven hops) points to Saint Petersburg. IPv6 did
  not work there, so everything is IPv4.
- **Outside:** a server of ours at OVH in France, outside Russian
  filtering. It ran our echo, download and capture tools, and was the
  control for every result: what fails from Russia and works from France
  is the box.
- **Public services:** 1.1.1.1, Cloudflare, Google, Fastly, AWS S3,
  Selectel, and the public speed test servers of Hetzner and Vultr.

Neither of our own servers' addresses appears in these pages; examples use
public service addresses only.

## Method

Most tests are a pair: the same exchange with a listed name and with an
innocent one (`example.com`), from Russia and from France. A result counts
when the innocent version and the French control pass and the listed one
fails.

| Tool | Used for |
|---|---|
| curl, OpenSSL | ordinary clients |
| Python sockets | crafted first payloads, keep-alive, idle and timing tests |
| scapy | hand-built segments: splits, out-of-order, TTL decoys, IP fragments; kernel RSTs for its source ports were filtered |
| aioquic, `tools/field/quic.py` | QUIC v1 Initials; hand-built v1, v2 and draft-29 packets |
| tcpdump on both ends | what left, what arrived, what came back; GRO was off so captures showed packets as sent |
| mtr, TTL-limited decoys | where the box sits |
| tor | bootstrap through the box |

A "drop" in these pages means: the packet left the VPS, never arrived at
the server (seen on the OVH capture), and nothing came back. Counts like
"6 of 8" are tries of the same exchange on fresh connections.

## Repeat it

[`tools/field/`](../../tools/field/README.md) has two standard-library
Python scripts that repeat the core tests from any line: a server for
your own machine outside Russia and the probes. Reports from home and
mobile lines are the most useful next step.

## Caveats

- One afternoon, one line. Lists and thresholds will drift.
- Counts are small: most results are 4 to 30 tries. Where results were
  mixed we say so.
- The SNI-address and YouTube rules were seen towards a few address
  ranges; their full extent is not known. The profile's address ranges
  stand in for them with documentation prefixes.
- We cannot see the box itself. Rules describe behaviour, not the
  vendor's design; two different mechanisms that act the same are one
  rule here.

## How it maps to the model

| Field finding | Model feature |
|---|---|
| SNI list only on server port 443 | `ports` on a rule now means the service port, the port of the side that accepted the connection |
| Freeze only on flows opened from inside | `opened_by = "local"` on a rule |
| Random payloads dropped from the third flow on | `repeat = { after, window_secs, hold_secs }` on the `protocol` trigger |
| ECH with a listed outer name | the `ech` trigger |
| Only the first HTTP request is checked | `decide_on = "first-hello"` covers HTTP requests too |
| Out-of-order segments pass | reassembly joins segments in arrival order |
| A hello continues in the next TLS record only at a segment boundary | records are joined where a segment ended with one |
| Draft-29 Initials are read | draft-29 is decrypted with its own salt |
| IP fragments pass | the box does not reassemble fragments for inspection |
| Freeze counts packets with data both ways | `freeze-after` with `packets` and `direction = "both"` |
| Some names lift the freeze, as sent | `spare` on a rule, with `case_sensitive = true` |
| Handshake passes, data does not | the `drop-payload` action |

Tests for each of these are in `crates/tspu-core/tests/measured.rs` and
`measured_state.rs`.
