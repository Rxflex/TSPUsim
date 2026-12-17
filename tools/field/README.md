# Field probes

*[Русская версия](README.ru.md)*

Small Python scripts (standard library only, Python 3.10+; the QUIC
test also needs the `cryptography` package, the raw test root and
`scapy`) that repeat
the core tests of the [field study](../../docs/field-study/README.md) from
any line in Russia: home, mobile or a datacenter. Run them, and send the
report with the *Behaviour report* issue template; reports from other
operators and access types are what the model needs most.

| Script | Runs on | Does |
|---|---|---|
| `server.py` | a server of yours **outside** Russia | echoes TCP and UDP, serves downloads on request, also inside TLS |
| `probe.py` | the line **inside** Russia you want to measure | sends the probes, prints a Markdown report |
| `common.py`, `split.py`, `quic.py`, `disguise.py`, `raw.py` | next to `probe.py` | shared helpers, split hellos, hand-built QUIC Initials, tunnel look-alikes, raw packets |

## Run

On your server outside Russia (open the ports in its firewall):

```bash
python3 server.py --tcp 80,443,8443,47801,47802,47804,47805 --udp 47803 --tls 47806
```

If ports 80 or 443 are taken by a web server, leave them out: any server
that answers on them works for the probes, since a probe counts any reply.

On the line in Russia:

```bash
python3 probe.py --server <your server> --json report.json > report.md
```

`--only sni,dns,addr` runs only the tests that need no server of yours.
A full run takes about five minutes, most of it waiting for timeouts.

## What it tests

| Test | Probes | Field study result to compare with |
|---|---|---|
| `sni` | ClientHellos to 1.1.1.1:443 with listed and innocent names, case and suffix variants | [blocking.md](../../docs/field-study/blocking.md#the-sni-list) |
| `ports` | the same hello for `twitter.com` and `example.com` on 443, 8443, a high port and 80 | [SNI only on 443, TLS on 80](../../docs/field-study/blocking.md#where-the-sni-list-applies) |
| `split` | the hello to 1.1.1.1:443 in 2 segments, 50- and 8-byte segments, 3 s apart, and in two TLS records | [parsing.md](../../docs/field-study/parsing.md) |
| `host` | HTTP requests with listed `Host`, normalised variants and known gaps | [HTTP Host](../../docs/field-study/blocking.md#http-host) |
| `quic` | client Initials for QUIC v1, v2 and draft-29, built by hand, to 1.1.1.1:443 and your server's UDP port | [QUIC](../../docs/field-study/blocking.md#quic) |
| `flag` | eight random 400-byte first payloads to one port, then short ones | [the per-port flag](../../docs/field-study/classifier.md#random-looking-first-payloads) |
| `freeze` | a 300 KB download in 1,400 and 300-byte writes | [the 25-packet freeze](../../docs/field-study/hosting.md#the-25-packet-freeze) |
| `disguise` | what Reality, SelfSteal, Hysteria and WireGuard show the box: a TLS 1.3 download from your server's TLS port with listed, spared, unknown and own names; the same names in QUIC Initials; UDP flows | [names that lift the freeze](../../docs/field-study/hosting.md#names-that-lift-the-freeze), [tunnels](../../docs/field-study/hosting.md#tunnels-on-foreign-hosting) |
| `dns` | A queries to 8.8.8.8 | [DNS](../../docs/field-study/addresses.md#dns) |
| `addr` | TCP to Telegram data centres; borrowed names towards your server | [addresses.md](../../docs/field-study/addresses.md), [borrowed names](../../docs/field-study/hosting.md#borrowed-names-on-foreign-hosting) |
| `raw` | with root and scapy: hello halves out of order and an `example.com` decoy with a low TTL to 1.1.1.1:443, the hop count, the hello in IP fragments to your server's 443 | [parsing.md](../../docs/field-study/parsing.md) |

The `raw` test runs its own TCP handshakes on source ports
61000-61999. While it runs it adds an iptables rule that keeps the
kernel from resetting those flows, and removes it at the end:

```bash
iptables -I OUTPUT -p tcp --tcp-flags RST RST --sport 61000:61999 -j DROP
```

Without root or scapy the test is skipped. A decoy that passes the box
at the lowest TTL tells how many hops away the box is.

Results: `ok` the other end answered, `drop` silence until the 6 s
timeout, `reset` an RST came back, `closed` the server closed without
answering. A web server given TLS on port 80 closes or resets; only `drop`
points to the box.

## Reading the results

- Compare with the same run from outside Russia; only differences are the
  box.
- The `flag` pattern reads `. . D D D D D D` when the per-port flag is
  there: two flows pass, the rest are dropped.
- The `freeze` numbers count bytes; divide by the write size to get packets.
  About 25 packets (35 KB in 1,400-byte writes, 7.5 KB in 300-byte ones)
  is the datacenter result.
- Your server's provider matters: the freeze and the borrowed-name check
  only apply to some foreign hosting.

## A reference run

From the datacenter of the field study, 17 December 2026, against a
server of ours at OVH: every result matched the study. `twitter.com` was
dropped on 443 and passed on 8443 and 47801; the flag read
`. . D D D D D D`; the download stopped at 24 writes of 1,400 B and 27 of
300 B; Telegram timed out; `vk.com`, `www.google.com`,
`www.microsoft.com` and `dl.google.com` were dropped towards OVH and
`www.samsung.com` was not. The `split` and `quic` tests, three tries each,
found two things the first run had missed: two TLS records are joined when
each fills its own segment, and draft-29 Initials are read. The `raw`
test, run twice: the halves out of order passed for `twitter.com`, the
server was 7 to 8 hops away, decoys with TTL 1 and 2 left the hello
dropped and TTL 3 and up let it through, so the box sits between hops 2
and 3, as in the study; fragmented hellos passed for both names. The `disguise`
test found the spare list: `www.samsung.com` downloaded all 300 KB, while
no SNI, `example.com`, the server's own name and a random name froze after
18 records and `www.microsoft.com` and `dl.google.com` were dropped.

## What it does not do

The raw test does not try fake packets with bad checksums or sequence
numbers, or other desync methods; the field study describes those it
tried. Cloudflare does not answer QUIC v2, so only the run against your own
server says anything about v2. The probes only talk to 1.1.1.1, 8.8.8.8,
three Telegram addresses and your own server.

Before sending a report, remove your server's address and anything else
that identifies you.
