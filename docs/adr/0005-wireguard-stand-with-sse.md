# 0005. A WireGuard stand with a server-sent event view

- Status: accepted
- Date: 2026-12-16

## Context

The public stand has to put the model on the traffic of people who cannot
run the lab, and show each of them what happened to their own flows. It
needs a tunnel to the model that works on every platform, a way to tell
visitors apart, and a live view that a browser opens without a client.

## Decision

- Peers connect over WireGuard: clients exist for every system, and every
  peer gets a fixed address. The stand gives them addresses inside
  100.64.0.0/10, the subscriber range of the shipped profiles, so profiles
  need no change.
- The web view is part of `tspusim inline` (`--web`), so it sees the event
  stream directly. It is served with `tiny_http`, a small, synchronous HTTP
  server that fits the existing thread-per-task model; an async stack
  would bring a runtime for one page.
- Events reach the browser as server-sent events, written and flushed
  one at a time. WebSockets would add a dependency for one-way data.
- A visitor is identified by the source address of the HTTP connection,
  which inside the tunnel is the peer's own address.

## Consequences

- The page must be served on the tunnel address; behind a reverse proxy
  every visitor would share the proxy's address.
- One stand runs one profile; several profiles need several interfaces
  and queues.
- The operator sees every peer's flows in the terminal; the docs say so.
