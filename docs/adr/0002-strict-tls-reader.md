# 0002. Our own strict ClientHello reader

- Status: accepted
- Date: 2026-12-16

## Context

A TLS library parses what a server would accept. The TSPU parses less: IMC
2021 found that inconsistent record, handshake or TCP lengths, a ClientHello
split across segments, or another record in front of it, all hide the SNI.
These gaps are exactly what users test. `tls-parser`, the established Rust
parser, also has had no release since 2024.

## Decision

`inspect/tls.rs` reads the ClientHello itself: first record of the payload,
handshake type 1, every length consistent, SNI extension `host_name`. It
reports `TlsPartial` for a record that continues past the segment, so the
engine can model devices with and without reassembly.

## Consequences

The reader is about 120 lines and reproduces the published blind spots. It
is not a general TLS parser and must not be used as one. Since December
2026 it also collects the fields JA3 and JA4 need (ciphers, extensions,
groups, point formats, signature algorithms, ALPN, supported versions).
