# Roadmap

Behaviours that are documented but not modelled yet, roughly in priority
order. Each needs a source in `docs/research/` before it lands.

1. **Active probing.** Suspected Reality servers answered with the cover
   site's certificate (reports from June 2026).
2. **DNS tampering.** Queries to public resolvers answered with NXDOMAIN;
   needs a forged reply sent back towards the client.
3. **Hosted stand.** Run `stand/` on a public server and publish how to
   ask for a peer.
