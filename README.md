<div align="center">

<img src="docs/assets/banner.svg" alt="TSPUsim" width="100%">

**English** · [Русский](README.ru.md)

[![CI](https://img.shields.io/github/actions/workflow/status/Rxflex/TSPUsim/ci.yml?branch=main&label=CI)](https://github.com/Rxflex/TSPUsim/actions)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange)](https://www.rust-lang.org/)

TSPUsim is an open research model of the TSPU, the deep packet inspection
boxes Russian ISPs must install. It replays captures or sits inline on live
traffic and, for every packet, shows what the device sees, which rule fires
and what it does: RST injection, drops, throttling, the "16 KB" freeze or
whitelist mode. Each behaviour comes from a published measurement or a
community report, so researchers, developers of circumvention tools and
curious users can check why something is blocked and test a bypass
without a Russian connection.

**[Try it in your browser →](https://rxflex.github.io/TSPUsim/)**

</div>

## Table of contents

- [Features](#features)
- [Quick start](#quick-start)
- [Usage](#usage)
- [Configuration](#configuration)
- [Project structure](#project-structure)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [License](#license)

## Features

- **Browser playground:** craft a ClientHello over TCP or QUIC, or drop in a
  capture, and see every verdict, at <https://rxflex.github.io/TSPUsim/>. The
  model runs as WebAssembly; nothing is uploaded.
- **Sourced behaviour:** SNI-I…IV, QUIC v1 and QUIC SNI blocking (decrypted
  Initials), IP blocking and the
  measured timeouts from IMC 2021/2022, plus the 2024–2026 freeze, /32 bans
  and whitelist mode from community reports; every rule cites its source.
- **Explanations, not just verdicts:** a timeline of what the DPI parsed,
  why it gave up or fired, and how each packet was treated.
- **Captures in, captures out:** replay pcap or pcapng and write the traffic
  as it would leave the device, to compare in Wireshark.
- **Live lab:** three network namespaces and NFQUEUE put the model in front
  of real curl, browsers or proxy clients on any Linux machine.
- **Bypass probes:** `lab/probe.py` reshapes a real ClientHello (TCP
  segmentation, TLS record fragmentation, junk prefix, fooled decoy hellos
  as in zapret) to show which DPI weakness each technique uses.
- **The box, not just its DPI:** IPv4 fragment queues with the 45-fragment
  limit and TTL rewrite, a capacity that fails open or closed, the central
  exemption list, boxes that see one direction of an asymmetric path, and a
  link that goes to bypass or degrades on command; `lab/detect.py` finds a TSPU-like box on a path
  by its fragment handling.
- **Fingerprints:** JA3 and JA4 of every ClientHello, over TCP and QUIC, in
  the timeline and as a rule trigger.
- **Chance and scope:** a rule can act on a share of connections, stick to an
  address pair for hours, or apply to one port and transport only.
- **Hours and regions:** rules switch on and off by the box's local time, and
  operator or region profiles extend a shared base.
- **Upload shaping:** a rule can fire on a rate held for minutes and police
  one direction only.
- **Public stand:** a WireGuard server puts the model on other people's
  traffic; each of them watches their own flows on a live web page.
- **The TSPU of 2026:** one model of the box as reported in late 2026, for
  home and mobile networks: client fingerprints, VPN handshakes, fully
  encrypted traffic, parallel-handshake freezes, server bans that widen to
  the /24, whitelist mode with an SNI allow list.
- **Editable profiles:** devices are TOML files; sixteen ship, from the 2021
  throttler to 2026 mobile whitelists and overloaded nodes.

## Quick start

Prerequisites: Rust 1.88 or newer. The lab also needs Linux and root.

```bash
git clone https://github.com/Rxflex/TSPUsim.git
cd TSPUsim
cargo build --release
target/release/tspusim analyze examples/lab-sample.pcap
```

The output ends with a flow table like this:

```
Flows
  TCP 100.64.0.2:43350 → 198.51.100.7:443
    TLS SNI twitter.com · rule sni-i · passed 9 dropped 0 rewritten 5 · local→ 717 B, ←remote 0 B
  UDP 100.64.0.2:58166 → 198.51.100.7:443
    QUIC v1 · rule quic-v1 · passed 0 dropped 1 rewritten 0 · local→ 0 B, ←remote 0 B
```

## Usage

```bash
# Replay a capture against a profile, as text or JSON lines
target/release/tspusim analyze capture.pcapng -p profiles/community-2026.toml
target/release/tspusim analyze capture.pcapng --format json --after after.pcap

# Describe a profile in plain language
target/release/tspusim profile profiles/tspu-2022.toml

# Live lab: client → TSPU → "internet"
sudo lab/lab.sh up
sudo lab/lab.sh run profiles/tspu-2022.toml
sudo lab/lab.sh client curl -k --resolve twitter.com:443:198.51.100.7 https://twitter.com/
sudo lab/lab.sh client python3 lab/probe.py 198.51.100.7 twitter.com --split 40
sudo lab/lab.sh client python3 lab/detect.py 198.51.100.7
sudo lab/lab.sh down
```

The lab guide, with the results of each probe, is in [docs/lab.md](docs/lab.md).

### Public stand

```bash
sudo stand/stand.sh up --wan eth0 --endpoint stand.example.org
sudo stand/stand.sh add alice > alice.conf     # WireGuard config for a peer
sudo stand/stand.sh run profiles/community-2026.toml
```

Peers browse through the tunnel and open `http://100.64.1.1:8080/` to see
what the box did with their own flows. See [docs/stand.md](docs/stand.md).

<p align="center"><img src="docs/assets/stand.png" alt="The stand's web view" width="720"></p>

## Configuration

Behaviour lives in profiles, not environment variables:

| Profile | Models |
|---|---|
| `profiles/tspu-2026-fixed.toml` | the late-2026 box on home internet: SNI, QUIC SNI, ECH, fingerprints with bans, VPN handshakes, fully encrypted traffic, handshake bursts, 16 KB freeze, volume policing, upload shaping |
| `profiles/tspu-2026-mobile.toml` | the same core on mobile data: whitelist mode with an SNI allow list, Hello cut on TCP/443, UDP cut |
| `profiles/datacenter-2026.toml` | measured from a Russian datacenter in December 2026: silent SNI drops on 443 and QUIC on any port, Host on 80, borrowed names refused on foreign hosting, random payloads flagged per server port, freeze after 25 data packets both ways ([field study](docs/field-study/README.md)) |
| `profiles/tspu-2022.toml` | IMC 2022: SNI-I/II/IV, QUIC v1, IP blocking, measured timeouts |
| `profiles/throttle-2021.toml` | IMC 2021: Twitter throttling with loose matching |
| `profiles/community-2026.toml` | 16 KB freeze to hosting, /32 bans, SNI blocks over TCP and QUIC with reassembly |
| `profiles/hello-cut-2026.toml` | any ClientHello on TCP/443 dropped for 30% of connections; UDP/443 cut |
| `profiles/fingerprint-2026.toml` | drop after a ClientHello with a listed JA4, whatever the SNI |
| `profiles/quic-sni-2023.toml` | SNI read from decrypted QUIC Initials; QUIC v2 passes |
| `profiles/whitelist-mobile.toml` | mobile whitelist mode with DPI on allowed networks |
| `profiles/asymmetric-2022.toml` | a box that sees only upstream traffic: over-blocks subscriber servers |
| `profiles/faulty-link.toml` | a link that goes to bypass, comes back, then degrades silently |
| `profiles/upload-shaping-2026.toml` | uploads held above 300 Mbit/s for 10 minutes capped to 200 Mbit/s |
| `profiles/mobile-siberia-2026.toml` | mobile whitelist from 11:00 to 01:00 at UTC+7, built on a shared base |
| `profiles/daytime-throttle-2025.toml` | foreign hosting policed to 500 kbit/s in the daytime |
| `profiles/overload-2026.toml` | a node that fails open above its capacity (press reports, unconfirmed) |

The format (triggers, actions, timeouts) is described in
[docs/configuration.md](docs/configuration.md). `RUST_LOG` sets the log
level of the program's own diagnostics.

## Project structure

```
crates/
├── tspu-core/      # the model: device, fragment, packet, conntrack, inspect, policy, enforce, engine, trace
├── tspu-web/       # the model for the browser (wasm-bindgen)
└── tspusim/        # the CLI: capture replay, NFQUEUE inline mode, reports
profiles/           # device profiles (TOML)
lab/                # namespace lab, test server, bypass and detection probes
stand/              # public stand: WireGuard server around the inline model
web/                # site and playground (React, Vite; model as WebAssembly)
examples/           # a sample capture from the lab
docs/               # architecture, profiles, lab, research, ADRs
```

## Documentation

- [Getting started](docs/getting-started.md)
- [The lab](docs/lab.md)
- [Public stand](docs/stand.md)
- [Playground](docs/playground.md)
- [Profiles](docs/configuration.md)
- [Architecture](docs/architecture.md)
- [The TSPU in late 2026](docs/research/tspu-2026.md)
- [Field study: the ТСПУ from a Russian datacenter, December 2026](docs/field-study/README.md), and [probes to repeat it from your line](tools/field/README.md)
- [TSPU as a device](docs/research/tspu-device.md)
- [Published measurements](docs/research/papers.md)
- [Community reports and circumvention](docs/research/community-reports.md)
- [Roadmap](docs/roadmap.md)
- [Decisions (ADR)](docs/adr/)
- [Changelog](CHANGELOG.md)

Pages in `docs/` are in English; the index is also
[in Russian](docs/README.ru.md).

## Contributing

Observations from real networks are as welcome as code: use the
*Behaviour report* issue template. Branches follow Conventional Branch
(`feature/quic-sni`), commits follow Conventional Commits
(`feat(inspect): read the SNI from QUIC initials`). Before a pull request:

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Details: [CONTRIBUTING.md](CONTRIBUTING.md). TSPUsim exists to make a
censorship system understandable; do not use it to build or tune one.

## License

[GPL-3.0-or-later](LICENSE).
