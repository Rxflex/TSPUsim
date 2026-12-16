# Getting started

## Prerequisites

- Rust 1.88 or newer (`rustup`, stable channel).
- For the lab: Linux, root, `iproute2`, `iptables` with the NFQUEUE target,
  `ethtool`, `openssl`, `python3` and `curl`. On Debian or Ubuntu:

```bash
sudo apt-get install -y iproute2 iptables ethtool openssl python3 curl tcpdump
```

## Build and test

```bash
cargo build --release
cargo test
```

The binary is `target/release/tspusim`.

## Analyse a capture

```bash
target/release/tspusim analyze capture.pcapng --profile profiles/tspu-2022.toml
```

Captures may be pcap or pcapng with Ethernet, Linux cooked (SLL) or raw IP
frames. Addresses in the capture must match the profile's `[network] local`
prefixes: edit a copy of the profile to set your own subscriber network.

`--format json` prints one JSON object per line. `--after out.pcap` writes
the traffic as it would leave the device: dropped packets removed, rewritten
packets in their RST/ACK form. Open both files in Wireshark to compare.

Rules with hours follow the capture's own timestamps. `--clock "sat 23:58"`
replays the capture as if it started at that local time.

## Run the lab

See [lab.md](lab.md).

## Checks before a pull request

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
```
