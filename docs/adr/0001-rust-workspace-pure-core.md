# 0001. Rust workspace with a pure model crate

- Status: accepted
- Date: 2026-12-16

## Context

The model has to run on recorded captures, inline on live traffic, and later
behind a web page. Results must be reproducible so people can compare notes.

## Decision

A `tspu-core` library holds the whole model with no I/O and no wall clock:
the caller passes packet bytes and a timestamp. Front ends live in the
`tspusim` binary. Rust gives a single static binary that is fast enough to
sit on a live link. Dependencies: `etherparse` (packets), `httparse` (HTTP),
`ipnet` (prefixes), `serde` and `toml` (profiles), `thiserror`; the binary
adds `clap`, `anyhow`, `pcap-file`, `serde_json`, `tracing-subscriber` and
`nfq`.

## Consequences

Replays are deterministic and tests need no sleeps or sockets. Every front
end (pcap, NFQUEUE, a future web stand) shares the same behaviour. Holding
packets (needed for fragment buffering) must be expressed as verdicts the
front ends can carry out.
