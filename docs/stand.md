# The public stand

The lab needs root on your own machine. The stand is for everyone else.
They connect to a server over WireGuard, browse as usual, and watch on a
web page what the modelled TSPU does with their traffic.

![The stand's web view](assets/stand.png)

```
peer (WireGuard) ──▶ wg0 ──▶ NFQUEUE ──▶ tspusim inline ──▶ NAT ──▶ internet
                                             │
                          web view http://100.64.1.1:8080/  (own flows only)
```

## What it takes

- A Linux server with a public address. WireGuard is in the kernel since
  5.6; elsewhere `wireguard-go` is used.
- `wireguard-tools`, `iptables`, and a Rust toolchain to build `tspusim`.

## Setup

```bash
cargo build --release
sudo stand/stand.sh up --wan eth0 --endpoint stand.example.org
```

`up` creates `wg0` with the address 100.64.1.1/24. Peers get 100.64.1.2 and
up, inside the subscriber range of every shipped profile, so any profile
works unchanged. `up` also:

- sends every forwarded packet of a peer to NFQUEUE 1, with
  `--queue-bypass` so traffic still flows while no model runs;
- masquerades peers out of `--wan`;
- blocks outgoing mail (TCP 25) and traffic between peers;
- lets peers reach only the web view and ping on the server itself.

Rules live in their own chains (`TSPU-wg0`), and `down` removes them.

Start the model with the web view:

```bash
sudo stand/stand.sh run profiles/community-2026.toml
```

Extra arguments go to `tspusim inline`, e.g. `--clock 10:59` or
`--format json`. To keep it running, wrap the command in a systemd unit.

## Peers

```bash
sudo stand/stand.sh add alice > alice.conf
```

This prints a WireGuard client config with `AllowedIPs = 0.0.0.0/0` and
`DNS = 1.1.1.1`. The private key is printed once and not kept on the
server. Import the file into any WireGuard client and open
`http://100.64.1.1:8080/`. `stand.sh list` shows the peers and
`stand.sh remove alice` drops one.

## The web view

`tspusim inline --web ADDR` serves:

| Path | Returns |
|---|---|
| `/` | the page |
| `/info` | profile name, description, rule ids and the visitor's address (JSON) |
| `/events` | server-sent events: one JSON event per message, the same as `--format json` |

A visitor's stream carries only events of flows with the visitor's address
at one end, plus device events such as link changes. Flows to the web view
itself are left out. An address may hold four streams, and the stand 256 in
all. A slow reader that falls 1024 events behind loses events but keeps the
stream. The address comes from the TCP connection, so serve the page on the
tunnel address, not behind a proxy.

## Privacy and abuse

- The operator's terminal shows every peer's flows, SNI included. Peers
  should know this. To keep no record, send the output to `/dev/null`.
- Nothing stores payloads. The model reads ClientHellos, HTTP request
  heads and QUIC Initials, as the real box does.
- Hand out peers by invitation. Each one exits to the internet from the
  server's address.

## Several profiles

One stand runs one profile. For a second one, give it its own interface,
subnet, ports and queue:

```bash
sudo env STAND_IFACE=wg1 STAND_NET=100.64.2 STAND_PORT=51821 STAND_QUEUE=2 \
  STAND_WEB_PORT=8081 STAND_DIR=/etc/tspusim-stand-2 \
  stand/stand.sh up --wan eth0 --endpoint stand.example.org
```

Give `stand.sh add` and `run` the same variables.

## What peers will and will not see

Rules on names (`sni`, `quic-sni`, `http-host`), on fingerprints and on
rates act on real sites: with `tspu-2022`, `twitter.com` is cut. Rules on
addresses in the shipped profiles name documentation ranges
(198.51.100.0/24, 203.0.113.0/24), so they do not touch real hosts. Edit a
copy of the profile to point them at real networks.

The stand was tested inside the lab: the stand in the box namespace, the
lab client as a peer over `wireguard-go`. `twitter.com` was cut by SNI-I,
`example.org` loaded, and the page streamed both. A second subscriber at
another address saw none of these events.
