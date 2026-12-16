# 0004. ring for QUIC Initial decryption

- Status: accepted
- Date: 2026-12-16

## Context

Reading the SNI of a QUIC Initial needs HKDF-SHA256, AES-128-GCM and the
AES-based header protection of RFC 9001. Writing any of these ourselves is
out of the question. The candidates were `ring`, which has all three
including a ready QUIC header-protection key, and the RustCrypto crates
(`hkdf`, `sha2`, `aes-gcm`, `aes`), which need four dependencies and a
hand-written mask step.

## Decision

`tspu-core` depends on `ring`. Decryption lives in
`inspect/quic/initial.rs`; the RFC 9001 Appendix A.2 packet is a test
fixture, so a wrong derivation fails the suite.

## Consequences

One well-audited dependency covers the whole step. `ring` builds C and
assembly, so the core is no longer pure Rust; it supports the platforms we
target (Linux, macOS, Windows). `unsafe_code = "forbid"` still holds for our
own code.
