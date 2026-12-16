# The lab

The lab puts the model inline between a client and a small "internet" on one
Linux machine, with three network namespaces:

```mermaid
flowchart LR
    client["tspu-client<br/>100.64.0.2"] --- box["tspu-box<br/>NFQUEUE → tspusim inline"] --- net["tspu-net<br/>198.51.100.7, 198.51.100.66, 203.0.113.66"]
```

- `tspu-client` is the subscriber, inside `100.64.0.0/10` (the local side in
  every shipped profile).
- `tspu-box` routes between the two and sends every incoming packet to
  NFQUEUE 0 before routing, as a device one hop upstream would see it. With
  no simulator attached, traffic passes (`--queue-bypass`).
- `tspu-net` runs `lab/server.py`: HTTP on 80 and HTTPS on 443 for any SNI,
  both serving a 64 KiB `blob.bin`. `198.51.100.66` and `203.0.113.66` are
  the "banned" addresses of the profiles.

Offloads are turned off on every veth so the model sees packets as they are
on the wire.

## Start, use, stop

```bash
sudo lab/lab.sh up
sudo lab/lab.sh run profiles/tspu-2022.toml     # in a second terminal; prints the event stream
sudo lab/lab.sh client curl -k --resolve twitter.com:443:198.51.100.7 https://twitter.com/
sudo lab/lab.sh down
```

`lab.sh client` runs any command in the client namespace, without proxy
variables from the host.

## Reproducing behaviours

| Profile | Command (prefix `sudo lab/lab.sh client`) | Result |
|---|---|---|
| `tspu-2022` | `curl -k --resolve twitter.com:443:198.51.100.7 https://twitter.com/` | reset (SNI-I) |
| `tspu-2022` | `curl -k --resolve play.google.com:443:198.51.100.7 https://play.google.com/` | hangs (SNI-II) |
| `tspu-2022` | `curl http://203.0.113.66/` | hangs (IP block) |
| `community-2026` | `curl -o /dev/null http://198.51.100.7/blob.bin` | about 16 KB arrive, then the transfer hangs |
| `whitelist-mobile` | `curl http://198.51.100.200/` | hangs (outside the allow list) |

## Probing bypasses

`lab/probe.py` sends a real ClientHello (from Python's `ssl`), optionally
reshaped, and reports what came back:

```bash
sudo lab/lab.sh client python3 lab/probe.py 198.51.100.7 x.com --split 40
sudo lab/lab.sh client python3 lab/probe.py 198.51.100.7 x.com --tlsrec 30
sudo lab/lab.sh client python3 lab/probe.py 198.51.100.7 x.com --fake www.google.com --repeats 6
sudo lab/lab.sh client python3 lab/probe.py 198.51.100.7 x.com --fake www.google.com --fool ttl=1
```

`--fake` injects decoy ClientHellos through a raw socket before the real
one, fooled so the server drops them: a random sequence number (`badseq`,
the default) or a TTL that expires at the box (`ttl=1`). This is the main
technique of zapret-discord-youtube
([circumvention-tools.md](research/circumvention-tools.md)).

Results we got with the shipped profiles (SNI `twitter.com` for
`tspu-2022`, `x.com` for `community-2026`):

| Probe | `tspu-2022` | `community-2026` |
|---|---|---|
| plain | handshake passes | reset |
| `--split 1` or `--split 40` (two TCP segments) | handshake passes | reset |
| `--tlsrec 30` (two TLS records) | handshake passes | handshake passes |
| `--fake www.google.com` (`badseq` or `ttl=1`) | handshake passes | handshake passes: the decoy settles the flow |
| `--junk 120` (junk before the hello) | DPI gives up; the real server closes too | same |

Python's ClientHello carries a post-quantum key share and does not fit in one
segment, so the 2022 model, which does not reassemble, never sees its SNI;
curl's smaller ClientHello is blocked. That is why the 2026 profile
reassembles: SNI blocking keeps working on modern browsers.

## Recording a capture

```bash
sudo lab/lab.sh capture /tmp/lab.pcap     # stop with Ctrl-C
target/release/tspusim analyze /tmp/lab.pcap -p profiles/tspu-2022.toml
```

Capture with no simulator running to get the unfiltered traffic, then replay
it against different profiles.

## Limits

- The box is a router, not a transparent bridge. Packets are queued before
  routing, so a TTL-1 fake reaches the model and then expires, as in front
  of a TSPU one hop upstream; larger TTL margins are not modelled.
- Timing is real time; long hold times (420 s) need patience. Replays with
  `analyze` use capture timestamps instead.
