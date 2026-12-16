# Architecture

TSPUsim is a Cargo workspace with two crates:

- `crates/tspu-core`: the model. Pure Rust, no I/O apart from loading a
  profile; everything takes packet bytes and a timestamp and returns verdicts
  and events, so it runs the same offline and inline.
- `crates/tspusim`: the command-line program: capture replay, the NFQUEUE
  inline mode and profile descriptions.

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
        engine[Engine] --> packet[packet: decode, RST rewrite]
        engine --> conntrack[conntrack: roles, states, timeouts]
        engine --> inspect[inspect: TLS, HTTP, QUIC, budget]
        engine --> policy[policy: profiles, rules]
        engine --> enforce[enforce: drop, RST, throttle, freeze]
        engine --> trace[trace: events]
    end
```

## Packet path

For every packet `Engine::process(bytes, time)`:

1. **Decode** (`packet`): IPv4/IPv6, TCP/UDP/ICMP. IP fragments pass
   untouched (fragment buffering is not modelled yet).
2. **Track** (`conntrack`): find or open the flow. The first packet fixes
   the initiator and its side (local or remote, from `[network] local`). A
   flow seen without a SYN is `MidStream` and never inspected. A bare SYN
   from the responder marks the flow `role_confused`.
3. **Flow-start rules** (`policy`, `engine/matcher`): on a new flow,
   `destination` and `outside` triggers check the remote address.
4. **Inspect** (`inspect`, `engine/dpi`): while the flow's budget lasts,
   payloads from the local side are classified: TLS ClientHello (strict,
   single record), partial TLS record, HTTP request, QUIC v1 long header or
   unknown. An unknown payload over `unknown_abort_bytes` ends inspection;
   so does an exhausted `window`. With `reassembly_bytes` set, segments are
   joined until a TLS record is complete.
5. **Match** (`engine/matcher`): DPI triggers (`sni`, `http-host`,
   `quic-v1`) check the finding, subject to the rule's `when` condition.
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
| `conntrack` | `Connection` state machine and timeouts |
| `inspect` | `Finding`, the TLS/HTTP/QUIC readers, `InspectionBudget` |
| `policy` | profile format, `Rule`, `Trigger`, `Action`, validation |
| `enforce` | the `Enforcer` trait and one type per action |
| `engine` | `Engine`, flows, rule matching, narration |
| `trace` | `Event`, `EventKind` |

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
