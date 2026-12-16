# Roadmap

Behaviours that are documented but not modelled yet, roughly in priority
order. Each needs a source in `docs/research/` before it lands.

1. **Central controller.** Versioned rule pushes with per-box lag and failed
   deliveries, so boxes can run different rule sets.
2. **Port-scoped and probabilistic triggers.** ClientHello cuts on TCP/443
   for a share of connections; UDP/443-only blocks.
3. **Upload shaping** with a sustained-rate trigger.
4. **Time and region schedules.** Switch rule sets by time of day, as
   operators do with whitelist mode, and profiles that inherit from a base
   per operator, region and access type.
5. **Public stand.** A hosted instance that people reach through a tunnel,
   with a web page that streams the events of their own flows.
6. **Web playground.** Upload a capture or craft a ClientHello in the browser
   and see the timeline.
