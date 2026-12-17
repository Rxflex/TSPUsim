# How the box reads a flow

*[Русская версия](parsing.ru.md)*

The lists in [blocking.md](blocking.md) only matter if the box finds the
name. This page is about how it finds it: which bytes it joins, which
packet it drops, how long it keeps a decision and how far into a flow it
looks.

## TCP segments are joined, in arrival order

We built a 1,553-byte ClientHello (a browser-like hello with a
post-quantum key share, SNI at byte 156) and sent it with scapy in pieces.

| How the hello was sent | `twitter.com` |
|---|---|
| one segment | dropped |
| two segments, cut anywhere from byte 3 to byte 1,460 | dropped |
| 50-byte segments | dropped |
| 8-byte segments | dropped |
| 2, 3 or many segments, 3, 8 or 20 s apart | dropped |
| two segments, the second half sent first | **passes** |

The box joins segments, however small and however slow, but only in the
order they arrive. When the second half comes first it never sees a whole
hello, and the server's TCP stack puts the halves back together. The
model does the same: reassembly appends in arrival order, up to
`reassembly_bytes`.

Cuts beyond 1,460 bytes made IP packets larger than 1,500 bytes, which the
kernel fragmented; those tests were thrown out (see below for fragments).

## Which packet is dropped

With the hello in two segments, the server's capture showed:

- the first segment arrived and the server acknowledged it;
- the segment that completed the hello never arrived;
- the server's acknowledgement of the first segment never reached the
  client either.

The box lets the first part through because it cannot decide yet, and
drops the packet that lets it decide. From then on the flow is dead.

## What a block covers

After the decision, on a flow to our server on 443 captured at both ends:

- the client retransmitted the completing segment 9 times over 120 s;
  none reached the server;
- the server's ACKs, keepalives and FIN never reached the client;
- the flow stayed dead for at least 130 s, the length of the test.

So the box drops the whole flow, both directions, not just the packet with
the name. A new connection between the same two hosts right after works:
the block belongs to the flow, not to the address pair. In the profile:
`drop` with `hold_secs` on each rule.

## TLS records are joined only at segment boundaries

The first run, 16 December:

| How the hello was sent | `twitter.com` |
|---|---|
| one TLS record | dropped |
| two TLS records in one segment, cut at byte 1 of the body | passes |
| two TLS records, cut inside the SNI | passes |

The [field probes](../../tools/field/README.md) on 17 December, three tries
each towards 1.1.1.1:443, with `example.com` passing every time:

| Two TLS records, cut inside the SNI, sent as | `twitter.com` |
|---|---|
| one segment | passes, 3 of 3 |
| two segments, each holding one whole record | dropped, 3 of 3 |
| two segments, the first ending 3 bytes into the second record | passes, 3 of 3 |
| two segments, the first record holding only the handshake type byte | passes, 3 of 3 |

So the box does follow a hello into the next record, but only when the
record before ended exactly where a segment ended, and only once it has
the handshake header (type and length) to know the hello is unfinished.
In any other case it reads the first record alone, finds a truncated
hello and gives up. A server joins records whatever the segments, so the
handshake works. The classic `tlsrec` split still works as long as both
records travel in one segment, or the segment cut does not fall on the
record boundary. The model joins records under the same conditions
whenever `reassembly_bytes` is on.

## Decoys and where the box sits

We sent a fake hello for `example.com` with a low TTL, then the real hello
with the same sequence number.

| Decoy TTL | `twitter.com` afterwards |
|---|---|
| 1–2 | dropped: the decoy expires before the box |
| 3–6 | passes: the box saw the decoy, the server never did |

The box saw the decoy, decided "example.com, fine", and did not look at
the real hello that followed. That places it between hop 2 (the
provider's private edge) and hop 3 (its first public router), which is
also where mtr shows blocked flows dying. In the model:
`decide_on = "first-hello"`.

## IP fragments are not reassembled

A hello cut into IP fragments of 100, 300 and 600 bytes, towards our
server on 443:

| Fragments | `twitter.com` |
|---|---|
| 100, 300, 600 B | passes, 8 of 8; once 1 of 2 failed in an earlier run |

The fragments reached our server and it answered. The box does not put
fragments together before inspecting. Cloudflare drops IP fragments
itself, so this only works towards servers that accept them.

## How deep it looks

On a keep-alive HTTP connection to our server on port 80, we sent some
requests with `Host: example.com` and then one with `Host: twitter.com`:

| Innocent requests first | `twitter.com` request |
|---|---|
| 0 | dropped |
| 1, 2, 5, 10, 20 | passes |

Only the first request of a flow is checked; once the box has decided, it
stops reading. The same holds for TLS: the first ClientHello decides
(this is what makes decoys work). The model now settles a flow on the
first HTTP request as well as on the first hello.

A second ClientHello on one flow could not be tested cleanly: Cloudflare
resets such connections itself.

## Connection tracking

We opened a connection to our server, sent nothing for a while, then sent
a first payload with `Host: twitter.com`:

| Idle before the first payload | Result |
|---|---|
| 0, 30, 90, 180, 300, 480, 600 s | dropped |
| 900 s | passes |

The box keeps an idle established connection for between 10 and 15
minutes. After that it has forgotten the flow, and a payload in the middle
of a flow it does not know is not inspected. In the profile:
`[conntrack] established = 750`.

## Path

| Hop | What it is |
|---|---|
| 1 | the datacenter's gateway |
| 2 | the provider's private edge |
| (box) | in the link between 2 and 3, invisible to traceroute |
| 3 | the first public router |

The box did not show up as a hop of its own; we found it only by where
drops begin and by the decoy TTLs.
