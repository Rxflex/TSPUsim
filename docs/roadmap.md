# Roadmap

Behaviours that are documented but not modelled yet, roughly in priority
order. Each needs a source in `docs/research/` before it lands.

1. **QUIC SNI.** Decrypt QUIC Initial packets (keys derive from the
   connection id) and match the SNI, as TSPU has done since 2022–2023
   (FOCI 2026).
2. **Asymmetric paths.** A second box that sees only the upstream
   direction and takes the first packet it sees as the client
   (IMC 2022 §7.1.1). Lets the lab reproduce over- and under-blocking.
3. **Bypass state machine.** Per-link `filtering`, `bypass` and `faulty`
   states with the 3 s flap, a manual return to filtering and a silent fault
   that drops most traffic ([tspu-device.md](research/tspu-device.md)).
4. **Central controller.** Versioned rule pushes with per-box lag and failed
   deliveries, so boxes can run different rule sets.
5. **TLS fingerprints.** Match JA3/JA4-style hashes of the ClientHello to
   model the stale-uTLS blocks of 2026.
6. **Port-scoped and probabilistic triggers.** ClientHello cuts on TCP/443
   for a share of connections; UDP/443-only blocks.
7. **Upload shaping** with a sustained-rate trigger.
8. **Time and region schedules.** Switch rule sets by time of day, as
   operators do with whitelist mode, and profiles that inherit from a base
   per operator, region and access type.
9. **Public stand.** A hosted instance that people reach through a tunnel,
   with a web page that streams the events of their own flows.
10. **Web playground.** Upload a capture or craft a ClientHello in the browser
   and see the timeline.
