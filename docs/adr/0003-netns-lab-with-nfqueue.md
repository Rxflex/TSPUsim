# 0003. A namespace lab with NFQUEUE

- Status: accepted
- Date: 2026-12-16

## Context

People want to try real tools (curl, browsers, proxy clients, circumvention
tools) against the model, not only replay captures.

## Decision

`lab/lab.sh` builds three network namespaces (client, box, internet) joined
by veth pairs. The box forwards with an iptables NFQUEUE rule and
`tspusim inline` gives each packet its verdict; rewritten packets are passed
back as a new payload. Offloads are disabled so packets reach the model as
they are on the wire.

## Consequences

The lab needs only a Linux host and root, no containers or VMs, and any
program can run in the client namespace. The box is a router, so TTL tricks
behave differently from a transparent in-path device; this is documented in
`docs/lab.md`. A hosted public stand is a separate step (see roadmap).
