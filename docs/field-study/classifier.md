# Traffic without a name

*[Русская версия](classifier.ru.md)*

Most of the box's rules need a name. This page is about what it does with
traffic that has none: random-looking payloads, broken TLS, VPN protocols
and Tor.

## Random-looking first payloads

A flow whose first payload looks like random bytes (no protocol the box
knows, high entropy) is what Shadowsocks, VMess and similar tools send.
The first measurement, eight flows per payload to a Vultr server on port
80, looked like a coin toss:

| First payload | Dropped |
|---|---|
| random, 100 B | 6 of 8 |
| random, 411 B | 4 of 8 |
| random, 600 B | 3 of 8, then 2 of 8 |
| random, 1,200 B | 6 of 8 |
| `abcdef` then random | 6 of 8 |
| zeros | 0 of 8 |
| `GET` or `POST` request line, then random | 0 of 8 |
| half printable, base64 | 0 of 8 |
| `17 03 03` (TLS application data header), then random | 0 of 8 |

It is not a coin toss. On fresh ports of our own server, one flow after
another:

```
flow:    1 2 3 4 5 6 7 8 9 10
result:  . . D D D D D D D D      (. passes, D dropped)
```

The same pattern on Vultr port 80 and on three ports of ours (47805, 8443, 22022):
**the first two flows pass, the third and every later one is dropped.**
The box keeps a flag per server address and port.

### What the flag is attached to

| Test | Result |
|---|---|
| a new port on the same server | starts again at `. . D` |
| 12 flows from fixed client ports while flagged | all dropped: the client port does not matter |
| a `GET` request to a flagged port | passes |
| a TLS hello for `example.com` to a flagged port | passes |

The flag belongs to the server's address and port, and it only blocks
random payloads; normal protocols to the same port still work.

### How long it lasts

| Test | Result |
|---|---|
| a random flow to a flagged port 15 s and 30 s later | dropped |
| the same 60, 180, 420 s later | passes |
| four random flows 20 s apart to a fresh port | all pass |
| 30 random flows of 80 B or less | all pass, and the port is not flagged afterwards |
| random flows of 100 B | counted |

So the flag is raised by the third random flow within a window shorter
than 20 s, and drops 30–60 s after the last one. Payloads of 80 B or less
are never counted. In one run three flows passed in the middle of a
flagged stretch and then drops resumed; we put that down to the flag
expiring and being raised again.

### Flows from outside

Five random flows from France to a listener on the Russian VPS:
`. . D D D`. The classifier works on flows opened from outside too, and a
TLS hello and a GET to that flagged port then passed.

### In the profile

```toml
[rule.trigger]
kind = "protocol"
protocols = ["fully-encrypted"]
min_len = 100
repeat = { after = 2, window_secs = 10, hold_secs = 45 }
```

`repeat` is new: the rule only fires once more than `after` matching flows
have reached one server port within `window_secs`, and then keeps firing
for `hold_secs` after the last one. Six printable bytes at the start did
not exempt a payload (unlike the Great Firewall, Wu et al. 2023), so the
model no longer exempts them; an HTTP request line did.

What this means for tools: a single long-lived tunnel connection survives;
a client that opens many short connections to one port (most proxy
clients do) gets its third and later connections dropped.

## Broken handshakes on port 80

Six tries each, to Vultr and to our server:

| First payload | Port 80 | Port 443 | High port |
|---|---|---|---|
| whole handshake record, body not a ClientHello | 6 of 6 dropped | 0 of 6 | 0 of 6 |
| handshake header with a length longer than the segment | 0 of 6 | | 0 of 6 |
| handshake record that says ClientHello, garbage inside | 0 of 6 | | 0 of 6 |

Together with [TLS on port 80](blocking.md#tls-on-port-80): on port 80 the
box drops anything it can read as a TLS handshake. In the profile:
`bad-handshake` on port 80.

## VPN protocols

To three UDP ports of our server (a high port, 51821 and 1194), three
times each, with the server answering in kind:

| Exchange | Result |
|---|---|
| WireGuard initiation (148 B, type 1) and response (92 B, type 2), then 8 transport packets | passes |
| OpenVPN hard reset v2 and server reset, then 8 data packets | passes |
| AmneziaWG-style initiation with a random header | passes |
| random datagrams of 100 and 600 B | pass |
| OpenVPN hard reset over TCP | passes |

Nothing blocked VPN handshakes by signature on this line, so the profile
has no `vpn-handshake` rule. UDP flows to foreign hosting are still
subject to the [freeze](hosting.md#the-25-packet-freeze): 40 datagrams of
148 B to our OVH server, one at a time, got 12 echoes, and so did a second
flow from a new source port right after. A WireGuard or OpenVPN tunnel
there has no name to [lift the freeze](hosting.md#names-that-lift-the-freeze)
and dies after a dozen packets each way. Mobile and
residential lines are reported to block WireGuard and OpenVPN; we could
not test those.

## SSH

SSH to our server on port 22: the banners and KEXINIT exchange went
through, and the session worked. (One OVH address bans all data, SSH
included; that is an address rule, see [hosting.md](hosting.md#a-server-whose-data-never-passes).)

## Tor

Tor's bootstrap stopped at 10%. TCP connections to the directory
authorities and relays opened, but the Tor TLS handshake never completed.
The relay addresses are not blocked; the handshake is. Which rule catches
it (SNI, fingerprint or the address mismatch) we did not isolate.

## Handshake bursts

Ten parallel downloads with the same SNI from curl, and six to eight
parallel hellos from OpenSSL, to a Russian speed test server: all
completed, and the next one did too. The burst rule reported on
residential lines was not seen here, so the profile has none.
