# Architecture

TSPUsim is a Cargo workspace with three crates:

- `crates/tspu-core`: the model. Pure Rust, no I/O apart from loading a
  profile; everything takes packet bytes and a timestamp and returns verdicts
  and events, so it runs the same offline and inline.
- `crates/tspusim`: the command-line program: capture replay, the NFQUEUE
  inline mode, the stand's web view and profile descriptions.
- `crates/tspu-web`: the model compiled to WebAssembly for the browser
  playground in `web/`.

```mermaid
flowchart LR
    pcap[pcap / pcapng] --> analyze
    nfq[Linux NFQUEUE] --> inline
    subgraph tspusim
        analyze
        inline
    end
    analyze --> engine
    inline --> engine
    subgraph tspu-core
        engine[Engine] --> device[device: capacity, exemptions]
        engine --> fragment[fragment: IPv4 fragment queues]
        engine --> packet[packet: decode, RST rewrite]
        engine --> conntrack[conntrack: roles, states, timeouts]
        engine --> inspect[inspect: TLS, HTTP, QUIC, budget]
        engine --> policy[policy: profiles, rules]
        engine --> enforce[enforce: drop, RST, throttle, freeze]
        engine --> trace[trace: events]
    end
```

## Packet path

For every packet `Engine::process(bytes, time)`:

0. **Device** (`device`, `engine/gate`): a packet from a direction the box
   does not see (`sees`) passes untouched. The link state comes next: lost
   during an outage, passed in bypass, sometimes lost when degraded. Then
   the packet counts against `capacity_pps`; above it the box fails open or
   closed. Traffic of an address in `exempt` passes.
1. **Decode** (`packet`): IPv4/IPv6, TCP/UDP/ICMP. IPv4 fragments go to the
   fragment queues (`fragment`), which answer `Verdict::Hold` and later
   release each held packet by its id in `Decision::released` or in the
   result of `Engine::sweep`. Fragments are not inspected.
2. **Track** (`conntrack`): find or open the flow. The first packet fixes
   the initiator and its side (local or remote, from `[network] local`). A
   flow seen without a SYN is `MidStream` and never inspected. A bare SYN
   from the responder marks the flow `role_confused`.
3. **Flow-start rules** (`policy`, `engine/matcher`): on a new flow,
   `destination` and `outside` triggers check the remote address; every
   one that matches attaches its enforcer.

   **Bans** (`engine/bans`): on every packet, a flow whose remote address
   is on the box's ban list gets an address block, and loses it when the
   ban runs out. Rules with a `ban` table add to the list when they fire;
   `Engine::sweep` forgets bans that ran out.
4. **Inspect** (`inspect`, `engine/dpi`): while the flow's budget lasts,
   payloads from the local side are classified: TLS ClientHello (strict;
   it continues in a second record only where a segment ended with the
   first), partial TLS record, HTTP request, decrypted QUIC v1 or draft-29
   Initial (SNI or partial ClientHello), other QUIC v1 long header,
   WireGuard or OpenVPN handshake, or unknown. An unknown first payload
   from the client that looks random is classed as fully encrypted. An unknown payload over `unknown_abort_bytes` ends inspection;
   so does an exhausted `window`. With `reassembly_bytes` set, segments are
   joined until a TLS record is complete.
5. **Match** (`engine/matcher`, `engine/lottery`): a rule's `transport` and
   `ports` must fit the flow; a rule with a `share` draws once per flow (or
   per address pair, if sticky). DPI triggers (`sni`, `http-host`,
   `quic-v1`, `quic-sni`, `tls-fingerprint`, `sni-outside`, `protocol`)
   check the finding, subject to the rule's `when` condition and `remote`
   prefixes.

   **Bursts** (`engine/burst`): complete ClientHellos are counted per
   server address, SNI and JA4 over all flows; a `hello-burst` rule fires
   when its count is reached within its window.

   **Meter** (`engine/shaping`): independently of the DPI budget, every
   packet adds its IP length to a per-second slot per direction; a
   `sustained-rate` rule fires once its direction has stayed at the rate
   for `window_secs` whole seconds.

   **Hours** (`clock`, `engine/schedule`): each packet gets the box's local
   time from the run's clock and `utc_offset`. A rule outside its `active`
   hours or `days` does not match, its enforcers are lifted from flows, and
   a `destination` or `outside` rule whose hours begin is run again on
   flows already open.
6. **Enforce** (`enforce`, `engine/apply`): each rule that fired leaves an
   enforcer on the flow. Every enforcer sees every packet; the harshest
   treatment wins (drop over RST/ACK over pass). Enforcers with a hold time
   are forgotten after that much idle time.
7. **Explain** (`trace`): each step that changes what the device knows emits
   an `Event` with a plain-language message, the rule id and the source.

## Modules of `tspu-core`

| Module | Owns |
|---|---|
| `packet` | `Packet`, `FlowKey`, decoding, the RST/ACK rewrite |
| `network` | `Side`, `NetworkMap` |
| `clock` | `UtcOffset`, `LocalTime`, hour windows, the `--clock` start time |
| `device` | path visibility, the link and its bypass switch, capacity, exemption list |
| `fragment` | IPv4 fragment queues, release with the first fragment's TTL |
| `conntrack` | `Connection` state machine and timeouts |
| `inspect` | `Finding`, the ClientHello and HTTP readers, JA3/JA4, QUIC Initial decryption and CRYPTO stream, VPN handshake signatures and the randomness test, `InspectionBudget` |
| `policy` | profile format, `extends` inheritance, `Rule`, `Trigger`, `Action`, `BanSpec`, validation |
| `enforce` | the `Enforcer` trait and one type per action |
| `engine` | `Engine`, flows, rule matching, the ban list and handshake-burst counters, narration, `Replay` for offline runs |
| `capture` | pcap and pcapng reading from bytes, link-layer stripping |
| `craft` | ClientHello, QUIC Initial and whole-exchange builders |
| `trace` | `Event`, `EventKind` |

The CLI's `stand` module serves the public stand's web view (`tiny_http`): it
fans the event stream out to the terminal and to per-address subscribers.

New behaviour usually means a new `Trigger` or `Action` variant, a reader in
`inspect` or an `Enforcer`, plus a profile that uses it and the source in
`docs/research/`.

## Design rules

- The model reproduces published or reported behaviour; each rule cites its
  source in the profile.
- No wall clock in the core: time comes with the packet, so replays are
  deterministic and tests need no sleeps.
- Readers model the device, not the protocol: the TLS reader is strict on
  purpose ([ADR 0002](adr/0002-strict-tls-reader.md)).
