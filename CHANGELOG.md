# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) and the
project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Site: separate pages for the summary, the playground, the field study and
  the probe kit; the study and the probe guide are read on the site, in
  English and Russian.
- Russian translation of the field study (`docs/field-study/*.ru.md`) and
  of the probe guide (`tools/field/README.ru.md`).
- `spare` on a rule: names that release a flow from it once its
  ClientHello (TLS or QUIC) or HTTP request shows one. Domain lists take
  `case_sensitive`.
- `datacenter-2026`: the hosting freeze spares `*.samsung.com`,
  `www.nvidia.com`, `wikipedia.org` and other names, as sent;
  `sni-address-apex` drops the bare `samsung.com` and `nvidia.com`; more
  borrowed names.
- Field study: names that lift the freeze, and what Reality, SelfSteal,
  QUIC and VPN tunnels run into on foreign hosting.
- Field probe `disguise` and a TLS mode for `server.py`.
- Field probe `raw` (root and scapy): hello halves out of order,
  low-TTL decoys with the hop count, and IP fragments.
- Field probes `split` and `quic`: a hello in segments, slow segments and
  TLS records, and hand-built QUIC v1, v2 and draft-29 Initials.
- QUIC draft-29 Initials are decrypted and read, as the probes found in the
  field.
- `tools/field/`: standard-library Python probes that repeat the core
  field tests from any line, with a server for the far end.
- Playground: send the halves of a split hello out of order, cut the hello
  into two TLS records, offer ECH, and five presets that replay the field
  study on `datacenter-2026`.
- A full field study of the ТСПУ from a VPS in a Russian datacenter
  (December 2026) in `docs/field-study/`: name lists and where they apply,
  how the box parses flows, the per-port payload classifier, rules for
  foreign hosting, address blocks and DNS. `datacenter-2026.toml` is
  calibrated on it.
- `opened_by` on a rule: `local`, `remote` or `any`, the side that opened
  the flow. The freeze and the SNI list only touch flows opened from
  inside.
- `repeat` on the `protocol` trigger: the rule fires only after more than
  `after` matching flows to one server port within `window_secs`, and keeps
  the port flagged for `hold_secs`.
- The `ech` trigger: a ClientHello that offers Encrypted Client Hello with a
  listed outer name.
- The `drop-payload` action: the TCP handshake passes, packets with data
  drop, as seen on a banned hosting address.
- The `bad-handshake` protocol: a whole TLS handshake record that is not a
  ClientHello, dropped every time on port 80 in the measurements.
- `direction` on `freeze-after`: `both` counts and freezes both ways, as
  measured (about 25 packets with data, TCP and UDP alike).
- The TSPU of late 2026: `profiles/base/tspu-2026.toml` with
  `tspu-2026-fixed` and `tspu-2026-mobile` on top, every rule cited, and
  `docs/research/tspu-2026.md` on the evidence and what is left out. The
  playground ships them with two mobile presets.
- Bans: a `[rule.ban]` table puts the flagged server on a box-wide list
  after a delay, per /32 or /64, for one transport or all, with pings left
  open, widening to the /24 after enough bans; a `banned` event. Bans run
  out.
- Triggers `protocol` (WireGuard and OpenVPN handshakes, and a fully
  encrypted first payload by the exemptions of Wu et al. 2023),
  `hello-burst` (parallel ClientHellos to one server, counted across
  flows) and `sni-outside` (an SNI allow list).
- `remote` on any rule limits it to remote prefixes.
- `tspu-core`: packet decoding, connection tracking with the IMC 2022
  timeouts, a strict ClientHello reader, HTTP Host and QUIC v1 detection,
  an inspection budget, optional TLS record reassembly, and enforcers for
  RST/ACK rewrite, delayed drop, drop, throttling, freeze after bytes or
  packets, address blocking and whitelist mode.
- `inspection.decide_on = "first-hello"`: the first ClientHello settles the
  flow, the weakness that fake-hello strategies use; on in `community-2026`.
- IPv4 fragment queues (`[fragments]`): fragments are held until the last
  one arrives and forwarded unreassembled with the first fragment's TTL; a
  duplicate or overlap, more than 45 fragments or 5 s without completion
  discards the queue (IMC 2022 §5.3.1). The engine returns `Verdict::Hold`
  and releases held packets by id.
- QUIC SNI: client Initials of QUIC v1 are decrypted (RFC 9001 keys), CRYPTO
  frames joined in any order, and across Initials with `reassembly_bytes`;
  the new `quic-sni` trigger matches the SNI (FOCI 2026). `decide_on =
  "first-hello"` also applies to QUIC.
- JA3 and JA4 fingerprints of every ClientHello over TCP or QUIC, shown in
  the event stream and checked against Wireshark; the `tls-fingerprint`
  trigger matches them, exactly or by prefix.
- Web playground (<https://rxflex.github.io/TSPUsim/>): the model as
  WebAssembly (`crates/tspu-web`) in a static page that crafts TCP and QUIC
  exchanges (SNI, split, decoy, post-quantum share, data sizes) or replays a
  capture, and shows each packet's verdict and the timeline; published by
  the `Playground` workflow.
- `tspu_core::capture` (reading captures from bytes), `engine::Replay` and
  `tspu_core::craft` (ClientHello, QUIC Initial and exchange builders), now
  shared by the CLI, the tests and the playground; `Policy::load_with`
  serves profiles from memory.
- Public stand: `tspusim inline --web ADDR` serves a page and a
  server-sent event stream in which each visitor sees only flows of their
  own address; `stand/stand.sh` runs a WireGuard server whose peers'
  traffic passes the model before NAT (`up`, `add`, `remove`, `list`,
  `run`, `down`), with outgoing mail and peer-to-peer traffic blocked.
- Hours and regions: `active` hours and `days` on any rule, checked
  against the box's local time (`[device] utc_offset`); a rule whose hours
  end lifts its blocks, an address rule whose hours begin catches running
  flows. `--clock` on `analyze` and `inline` sets the start time.
  `[profile] extends` and `without` build operator and region profiles on a
  base; new profiles `mobile-siberia-2026` (on `base/mobile-2026`) and
  `daytime-throttle-2025`.
- Upload shaping: the `sustained-rate` trigger fires once a flow's rate in
  one direction holds for a window of seconds, and `throttle` takes a
  `direction`; new profile `upload-shaping-2026` (BedolagaBD B15) and
  `lab/bulk.py` with sink and source ports on the lab server.
- Rule scope and chance: `transport`, `ports`, `share` and `sticky_secs` on
  any rule, with a `spared` event when a draw leaves a flow alone; the
  `client-hello` trigger matches any ClientHello whatever its SNI.
- `[device]`: `capacity_pps` with `overload = "fail-open" | "fail-closed"`,
  and an `exempt` address list.
- `[device] sees = "upstream" | "downstream"`: a box on an asymmetric path,
  which takes a SYN/ACK as the opening packet (IMC 2022 §7.1.1).
- The link and its bypass switch: `link-down`, `restore` and
  `degrade LOSS` commands, on a schedule in the profile or live through
  `tspusim inline --control PATH` (`lab.sh ctl`).
- Profiles: `tspu-2022`, `throttle-2021`, `community-2026`,
  `whitelist-mobile`, `overload-2026`, `asymmetric-2022`, `faulty-link`,
  `quic-sni-2023`, `fingerprint-2026`, `hello-cut-2026`.
- `tspusim analyze`: replay pcap or pcapng captures with a timeline, a flow
  table, JSON output and an "after the device" capture.
- `tspusim inline`: run the model on live traffic through Linux NFQUEUE.
- `tspusim profile`: validate and describe a profile.
- Lab: three network namespaces, a threaded test server with a UDP echo,
  `probe.py` for ClientHello segmentation, record fragmentation, junk-prefix
  and fooled decoy-hello probes, `detect.py`, which finds a TSPU-like box by
  its fragment handling, `echo.py`, the echo-server experiment for
  asymmetric paths, and `quic.py`, real QUIC handshakes with optional decoy
  Initials. `probe.py --classic` changes the client's fingerprint.
- Documentation: architecture, profiles, lab, ADRs, and research notes on
  papers, community reports, zapret-discord-youtube strategies and TSPU as
  a device.

### Changed
- The site is now a React app (Vite, shadcn/ui, Magic UI, the `darkmatter`
  theme): a summary of the field study and a playground with scenarios, a
  request bar, the path through the box, a one-line verdict and packet
  cells. `web/build.sh` builds it into `web/dist/`.
- Site text is set in Geist instead of a monospace face; mono is kept for
  code and data.
- The trigger reference moved to `docs/triggers.md`.
- With `reassembly_bytes` on, a ClientHello continues in the next TLS record
  when the record before ended exactly where a segment did, as measured;
  records in one segment are still not joined.
- `ports` on a rule means the service port, the port of the side that
  accepted the connection, so flows opened from outside are scoped the
  same way.
- `decide_on = "first-hello"` also settles a flow on its first HTTP
  request: only the first request was checked in the field.
- `fully-encrypted` no longer exempts six printable bytes at the start, and
  an HTTP request line followed by unparsable headers counts as HTTP; both
  follow the December 2026 measurements.
- The packet budget of `freeze-after` counts only packets with data.
- Every address rule that matches a new flow applies, not only the first,
  so whitelist mode stacks with the hosting freeze.
- The lab queues packets before routing, so TTL-1 fakes reach the model.
- `community-2026` blocks QUIC by SNI instead of the blanket v1 fingerprint.
- The lab server also serves HTTPS on 8443.
- `lab.sh run` rebuilds the release binary when cargo is available.
- `Engine::sweep` returns a `Sweep` with events and released packets.

### Fixed
- A ClientHello split after its first bytes, before the 5-byte record
  header was complete, evaded reassembly.
