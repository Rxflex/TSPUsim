# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) and the
project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- `inspection.decide_on = "first-hello"`: the first ClientHello settles the
  flow, the weakness that fake-hello strategies use; on in `community-2026`.
- `probe.py --fake SNI --fool badseq|ttl=N --repeats N`: decoy ClientHellos
  injected through a raw socket.
- Research notes on zapret-discord-youtube strategies.

### Changed
- The lab queues packets before routing, so TTL-1 fakes reach the model.

### Fixed
- A ClientHello split after its first bytes, before the 5-byte record
  header was complete, evaded reassembly.

- `tspu-core`: packet decoding, connection tracking with the IMC 2022
  timeouts, a strict ClientHello reader, HTTP Host and QUIC v1 detection,
  an inspection budget, optional TLS record reassembly, and enforcers for
  RST/ACK rewrite, delayed drop, drop, throttling, freeze after bytes or
  packets, address blocking and whitelist mode.
- Profiles: `tspu-2022`, `throttle-2021`, `community-2026`,
  `whitelist-mobile`.
- `tspusim analyze`: replay pcap or pcapng captures with a timeline, a flow
  table, JSON output and an "after the device" capture.
- `tspusim inline`: run the model on live traffic through Linux NFQUEUE.
- `tspusim profile`: validate and describe a profile.
- Lab: three network namespaces, a threaded test server and `probe.py` for
  ClientHello segmentation, record fragmentation and junk-prefix probes.
- Documentation: architecture, profiles, lab, research summaries, ADRs.
