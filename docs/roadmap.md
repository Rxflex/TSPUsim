# Roadmap

Behaviours that are documented but not modelled yet, roughly in priority
order. Each needs a source in `docs/research/` before it lands.

1. **QUIC SNI.** Decrypt QUIC Initial packets (keys derive from the
   connection id) and match the SNI, as TSPU has done since 2022–2023
   (FOCI 2026).
2. **IP fragment handling.** Buffer fragments, forward them unreassembled
   with the first fragment's TTL, discard on overlap, more than 45 fragments
   or 5 s timeout (IMC 2022 §5.3.1). Needs held packets in the NFQUEUE loop.
3. **TLS fingerprints.** Match JA3/JA4-style hashes of the ClientHello to
   model the stale-uTLS blocks of 2026.
4. **Port-scoped and probabilistic triggers.** ClientHello cuts on TCP/443
   for a share of connections; UDP/443-only blocks.
5. **Upload shaping** with a sustained-rate trigger.
6. **Time and region schedules.** Switch rule sets by time of day, as
   operators do with whitelist mode.
7. **Public stand.** A hosted instance that people reach through a tunnel,
   with a web page that streams the events of their own flows.
8. **Web playground.** Upload a capture or craft a ClientHello in the browser
   and see the timeline.
