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
| `quic-sni-2023` | `lab/quic.py hello 198.51.100.7 twitter.com` (see [QUIC](#quic)) | completes: the post-quantum hello spans two Initials |
| `hello-cut-2026` | 30 × `curl -k https://198.51.100.7/`, then the same on port 8443 | 21 of 30 pass on 443, 30 of 30 on 8443; QUIC on UDP/443 dropped, on UDP/8443 completes |
| `asymmetric-2022` | `sudo lab/lab.sh client python3 lab/echo.py serve`, then `sudo lab/lab.sh net python3 lab/echo.py hello 100.64.0.2 play.google.com` | blocked after 6 round trips; with `tspu-2022` the flow is left alone |
| `overload-2026` | the SNI-I `curl` above, during a UDP flood from the client | sometimes `200`: the node fails open; blocked again once the flood stops |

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

## QUIC

`lab/quic.py` runs real QUIC handshakes with aioquic, which the system
Python lacks; install it in a virtual environment:

```bash
python3 -m venv /tmp/qv && /tmp/qv/bin/pip install aioquic
sudo ip netns exec tspu-net /tmp/qv/bin/python lab/quic.py serve /tmp/tspusim-lab/cert.pem /tmp/tspusim-lab/key.pem &
sudo ip netns exec tspu-client /tmp/qv/bin/python lab/quic.py hello 198.51.100.7 x.com
sudo ip netns exec tspu-client /tmp/qv/bin/python lab/quic.py hello 198.51.100.7 x.com --fake www.google.com --repeats 2
```

| Profile | example.org | blocked name | blocked name, `--fake` |
|---|---|---|---|
| `tspu-2022` (`quic-v1`) | dropped | dropped | dropped |
| `quic-sni-2023` | completes | completes: the hello spans two Initials | completes |
| `quic-sni-2023` with `reassembly_bytes = 4096` | completes | dropped | completes |
| `community-2026` | completes | dropped | completes with 2 decoys, frozen with 6 |

The decoy settles the flow (`decide_on = "first-hello"`), but the server
answers every decoy. With 6 of them its replies pass 16 KB, and the
`freeze-16k` rule for the hosting network stops the real handshake.

## Fingerprints

With `profiles/fingerprint-2026.toml`, whose JA4 stands in for a stale
client fingerprint:

| Client | Result |
|---|---|
| `curl https://x.com/` | `200`: another fingerprint, the SNI does not matter |
| `probe.py 198.51.100.7 example.org` | dropped after the ClientHello |
| `probe.py 198.51.100.7 example.org --classic` | handshake passes: the fingerprint changed |

The JA4 of Python's hello depends on the OpenSSL version. If the second row
passes on your machine, copy the JA4 from the `dpi saw` line into the
profile.

## Upload shaping

`lab/bulk.py` measures bulk TCP speed second by second against two ports of
the lab server: a sink on 9 for uploads and a source on 19 for downloads.
The shipped profile waits ten minutes at 300 Mbit/s, so for a lab run lower
the numbers in a copy:

```bash
sed 's/= 37500000/= 2000000/; s/= 600/= 5/; s/= 25000000/= 250000/; s/= 2500000/= 25000/' \
  profiles/upload-shaping-2026.toml > /tmp/upload-lab.toml
sudo lab/lab.sh run /tmp/upload-lab.toml
```

```bash
sudo lab/lab.sh client python3 lab/bulk.py upload 198.51.100.7 15
```

```bash
sudo lab/lab.sh client python3 lab/bulk.py download 198.51.100.7 10
```

| Transfer | Result |
|---|---|
| upload | about 120 MB/s for 5 s, then about 110 KB/s: the rule fired |
| download | about 130 MB/s throughout |

The upload settles below the 250 KB/s cap: the policer drops instead of
queueing, and TCP backs off on every loss, as with the 2021 throttling.

## Hours

`lab.sh run` passes extra arguments to `tspusim inline`, so `--clock` sets
the box's local time. With `profiles/mobile-siberia-2026.toml`, whose
whitelist runs from 11:00 to 01:00 at UTC+7:

```bash
sudo lab/lab.sh run profiles/mobile-siberia-2026.toml --clock 10:59
```

```bash
sudo lab/lab.sh client ping -c 100 203.0.113.66
```

| Start | Result |
|---|---|
| `--clock 10:59` | the ping answers for a minute, then stops: at 11:00 the running flow is caught; `198.51.100.7` stays reachable |
| `--clock 00:59` | the ping is dropped for a minute, then answers: at 01:00 the rule is lifted |

## Link faults by hand

While `lab.sh run` is going, `lab.sh ctl` sends link commands to the box:

```bash
sudo lab/lab.sh ctl link-down     # 3 s outage, then bypass: blocked sites open
sudo lab/lab.sh ctl restore       # 3 s outage, then filtering again
sudo lab/lab.sh ctl degrade 0.9   # silent fault: 90% of packets lost
```

Results with an SNI-I rule for twitter.com:

| Link state | `curl` to twitter.com |
|---|---|
| filtering | reset |
| link down | times out |
| bypass | `200` |
| restored | reset |
| degraded, 50% loss | `ping` loses about 78% of round trips |

`profiles/faulty-link.toml` runs the same sequence on a schedule.

## Detecting the box

`lab/detect.py` checks whether a path treats IP fragments the way TSPU does
(IMC 2022 §5.3.1). It sends UDP datagrams, cut into 8-byte fragments, to
the echo service on port 7 of the lab server and checks which come back:

```bash
sudo lab/lab.sh client python3 lab/detect.py 198.51.100.7
```

| Case | Linux host only | Through `tspu-2022` |
|---|---|---|
| 1 fragment (control) | echoed | echoed |
| 45 fragments | echoed | echoed |
| 46 fragments | echoed | lost |
| 4 fragments, one duplicated | echoed | lost |

Outside the lab the target needs a UDP echo service. The probe sends no
trigger, so it shows only that a TSPU-like fragment queue is on the path.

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
- `lab.sh run` rebuilds first; until the box starts, traffic passes
  unfiltered (`--queue-bypass`), so wait for its header line.
- In `inline` mode, stale fragment queues and flows are swept only when a
  packet arrives, so an idle lab keeps an incomplete queue a little longer
  than 5 s.
- Timing is real time; long hold times (420 s) need patience. Replays with
  `analyze` use capture timestamps instead.
