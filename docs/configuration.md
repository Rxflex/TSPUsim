# Profiles

A profile is a TOML file that describes one modelled device: who the
subscribers are, how far the DPI looks, how long the tracker remembers, and
the behaviours (rules). The shipped profiles are in `profiles/`:

| Profile | Models |
|---|---|
| `datacenter-2026.toml` | measured from a Russian datacenter in December 2026: silent SNI drops on 443 and QUIC on any port, Host on 80, first message decides, borrowed names refused on foreign hosting, random payloads flagged per server port, freeze after 25 data packets both ways ([field study](field-study/README.md)) |
| `tspu-2022.toml` | IMC 2022: SNI-I, SNI-II, SNI-IV, QUIC v1, IP blocking, measured timeouts |
| `throttle-2021.toml` | IMC 2021: Twitter throttling with loose matching |
| `community-2026.toml` | 2024–2026 reports: 16 KB freeze to hosting, /32 bans, SNI blocks over TCP and QUIC with reassembly |
| `hello-cut-2026.toml` | any ClientHello on TCP/443 dropped for 30% of connections; UDP/443 cut, UDP/8443 open |
| `fingerprint-2026.toml` | drop after a ClientHello with a listed JA4, whatever the SNI (stand-in hash) |
| `quic-sni-2023.toml` | FOCI 2026: SNI read from decrypted QUIC Initials, QUIC v2 passes |
| `whitelist-mobile.toml` | mobile whitelist mode with DPI on allowed networks |
| `asymmetric-2022.toml` | a box that sees only upstream traffic (IMC 2022 §7.1.1) |
| `faulty-link.toml` | a link that goes to bypass, is restored centrally, then degrades silently |
| `upload-shaping-2026.toml` | uploads held above 300 Mbit/s for 10 minutes capped to 200 Mbit/s; downloads untouched |
| `mobile-siberia-2026.toml` | extends `base/mobile-2026.toml`: whitelist mode from 11:00 to 01:00 at UTC+7 |
| `daytime-throttle-2025.toml` | flows to foreign hosting policed to 500 kbit/s from 09:00 to 23:00 Moscow time |
| `overload-2026.toml` | a node that fails open above its capacity, plus an exemption list (press reports, unconfirmed) |

`profiles/base/` holds bases that other profiles extend. `tspusim profile
<file>` validates a profile and prints it in plain language.

## Sections

### `[profile]`

| Key | Type | Meaning |
|---|---|---|
| `name` | string | short name, shown in reports |
| `description` | string | what the profile models |
| `extends` | path | a profile to start from, relative to this file |
| `without` | list of ids | inherited rules to leave out |
| `operator`, `region`, `access` | string | what the profile stands for, e.g. `access = "mobile"`; shown by `tspusim profile` |

A profile that `extends` another starts from it. Its own values win and its
tables merge key by key. A `[[rule]]` with an inherited rule's `id` changes
only the keys it sets, so `id = "whitelist"` with `active = [...]` gives the
base rule hours. To change a trigger's `kind`, leave the old rule out with
`without` and add one under a new id. Bases chain up to eight levels.
`extends` needs a file: `Policy::from_toml` rejects it.

### `[network]`

| Key | Type | Meaning |
|---|---|---|
| `local` | list of CIDR | subscriber prefixes; every other address is remote |

### `[inspection]`

| Key | Default | Meaning |
|---|---|---|
| `window` | `8` | payload packets inspected per flow |
| `unknown_abort_bytes` | `100` | an unrecognised payload longer than this stops inspection |
| `inspect_remote` | `false` | also inspect packets from the remote side |
| `local_initiator_only` | `true` | only flows opened by the local side can trigger |
| `reassembly_bytes` | `0` | join TCP segments, or the CRYPTO data of several QUIC Initials, to complete a ClientHello up to this size; `0` is off |
| `decide_on` | `any-hello` | `first-hello`: the first complete ClientHello or HTTP request settles the flow, so later ones are not read |

### `[conntrack]` (seconds)

| Key | Default | Meaning |
|---|---|---|
| `syn_sent` | `60` | after the first SYN |
| `syn_received` | `105` | after the answer or a second SYN |
| `established` | `480` | after the handshake |
| `closing` | `10` | after FIN or RST (assumed) |
| `datagram` | `120` | UDP and other protocols (assumed) |

### `[fragments]`

IPv4 fragment handling as measured in IMC 2022 (§5.3.1). IPv6 fragments
always pass: their handling has not been measured.

| Key | Default | Meaning |
|---|---|---|
| `buffer` | `true` | hold fragments until the last one arrives, then forward them one by one, not reassembled |
| `max_fragments` | `45` | a queue with one more fragment is discarded |
| `timeout_secs` | `5` | an incomplete queue is discarded after this long |
| `ttl_rewrite` | `true` | later fragments leave with the first fragment's TTL |

A duplicate or overlapping fragment discards the whole queue. Fragments are
not inspected by the DPI.

### `[device]`

| Key | Default | Meaning |
|---|---|---|
| `sees` | `both` | `upstream`: only packets from local addresses pass the box; `downstream`: only packets to them |
| `capacity_pps` | `0` | packets per second the box filters; `0` is unlimited |
| `overload` | `fail-open` | above capacity: `fail-open` passes packets unfiltered, `fail-closed` drops them |
| `exempt` | `[]` | CIDR list; traffic to or from these addresses is never filtered |
| `flap_secs` | `3` | how long the link is down when it switches to or from bypass |
| `schedule` | `[]` | link commands at fixed times, see below |
| `seed` | `1` | seed of the random choices (rule shares, degraded-link loss) |
| `utc_offset` | `+03:00` | the box's local time, for rule hours |

A box that does not see both directions takes a SYN/ACK as the start of a
flow and its sender as the client, as the upstream-only boxes in IMC 2022
did. Packets of the other direction never reach it, so actions on them do
nothing: an upstream-only box cannot rewrite responses.

Each `[[device.schedule]]` entry has `at_secs` (from the start of the run or
of the capture) and a `command`:

| `command` | Keys | Effect |
|---|---|---|
| `link-down` | | power or line fault: the link is down for `flap_secs`, then in bypass, where nothing is filtered |
| `restore` | | the central operator returns the link to filtering, after a flap |
| `degrade` | `loss` (0–1) | a silent fault: filtering goes on, but that share of all packets is lost |

`tspusim inline --control PATH` takes the same commands live, one per
datagram on a Unix socket (`degrade 0.9`); the lab wraps it as
`lab.sh ctl`.

Capacity is counted in one-second windows, so above it the first packets of
each second are still filtered. Fail-open rests on press reports only.

### `[references.<key>]`

| Key | Meaning |
|---|---|
| `title` | paper, report or thread |
| `url` | where to read it |
| `note` | the section or detail used |

### `[[rule]]`

| Key | Meaning |
|---|---|
| `id` | unique id, shown in events |
| `title` | name of the behaviour |
| `reference` | a key of `[references]` |
| `when` | `normal` (default), `role-confused` or `always` |
| `trigger` | table with `kind`, see below |
| `action` | table with `kind`, see below |
| `transport` | `tcp` or `udp`; unset means both |
| `ports` | service ports the rule applies to (the port of the side that accepted the connection); empty means all |
| `opened_by` | `local`, `remote` or `any` (default): only flows opened from that side |
| `remote` | remote prefixes the rule applies to, e.g. `["203.0.113.0/24"]`; empty means all |
| `share` | `1.0` by default; the rule acts on this share (0–1] of the flows it matches, the rest are spared |
| `sticky_secs` | `0` by default; keep the draw for a client and server address pair this long, so a chosen pair stays blocked (or spared) |
| `active` | local hours the rule is on, e.g. `["08:00-23:00"]`; `22:00-06:00` runs past midnight; empty means always |
| `days` | weekdays the rule is on (`mon` … `sun`); a window counts for the day it starts; empty means every day |
| `ban` | table that also bans the remote address when the rule fires, see [Bans](#bans) |

Rules are checked in file order; the first matching DPI rule fires. A rule
that loses its draw does not fire, and the next matching rule is tried; the
event stream says the flow was spared. Draws come from a fixed-seed
generator (`[device] seed`, default 1), so a replay gives the same result. Every
flow-start rule (`destination`, `outside`) that matches a new flow applies,
and one DPI rule can join them; their enforcers stack and the harshest
outcome for each packet wins.

### Hours

Rule hours follow the box's wall clock in `utc_offset`. `tspusim analyze`
takes the clock from the capture's timestamps and `tspusim inline` from the
system clock; `--clock 23:58` or `--clock "sat 23:58"` makes either start at
that local time instead. Outside its hours a rule does not match. When its
hours end, flows it acts on are let go (a `lifted` event). When the hours of
a `destination` or `outside` rule begin, flows already open are caught on
their next packet, as when an operator switches whitelist mode on.

## Triggers

| `kind` | Keys | Fires when |
|---|---|---|
| `sni` | `domains`, `match` | a ClientHello's SNI matches |
| `http-host` | `domains`, `match` | an HTTP request's `Host` matches |
| `quic-v1` | `port` (443), `min_len` (1001) | a UDP payload to `port` starts with a QUIC v1 long header and is at least `min_len` bytes |
| `quic-sni` | `domains`, `match` | the ClientHello of a decrypted QUIC v1 or draft-29 client Initial carries a matching SNI |
| `client-hello` | | any ClientHello over TCP or QUIC, whatever its SNI, including the first segment of one that spans segments |
| `tls-fingerprint` | `ja3`, `ja4` | a ClientHello over TCP or QUIC has a listed JA3 hash or JA4; a pattern ending in `*` matches by prefix |
| `destination` | `subnets`, `ports` | a flow opens with the remote address in `subnets` (and port in `ports`, if set) |
| `outside` | `subnets` | a flow opens with the remote address in none of `subnets` |
| `sni-outside` | `domains`, `match` | a ClientHello over TCP or QUIC has no SNI, or one not on the list (an SNI allow list) |
| `hello-burst` | `count`, `window_secs` | `count` complete ClientHellos with the same SNI and JA4 reach one server address within `window_secs`, counted over all flows; hellos without SNI are not counted |
| `protocol` | `protocols`, `min_len` (0), `repeat` | a payload of at least `min_len` bytes is recognised as one of `wireguard`, `openvpn`, `bad-handshake` or `fully-encrypted` |
| `ech` | `domains`, `match` | a ClientHello over TCP or QUIC offers Encrypted Client Hello (extension `0xfe0d`) with a matching outer SNI |
| `sustained-rate` | `direction` (`both`), `rate_bytes`, `window_secs` | the flow's IP bytes in `direction` (`upload`, `download` or `both`) reach `rate_bytes` in each of `window_secs` whole seconds in a row |

`match` is `suffix` (default: the domain and its subdomains), `exact` or
`substring`.

QUIC Initial packets are encrypted with keys derived from the destination
connection ID (RFC 9001 §5.2), so the DPI can decrypt them. CRYPTO frames
are joined in any order within one packet. A post-quantum ClientHello, as
sent by current browsers and aioquic, needs two Initials; without
`reassembly_bytes` its SNI is not read. Whether the real device joins
Initials is not known. Draft-29 Initials are read as well; v2 is not.

### Fingerprints

Every ClientHello the DPI reads, over TCP or QUIC, gets a JA3 hash
(Salesforce) and a JA4 (FoxIO, BSD-3-Clause); the event stream prints both,
so `tspusim analyze` tells you what to put into a rule. Values were checked
against Wireshark 4.2 on curl, Python and aioquic hellos. For QUIC the JA4
starts with `q`, as the JA4 specification says; Wireshark 4.2.2 prints `u`
there. JA3 keeps wire order, so it changes on every connection of a client
that shuffles extensions (Chrome); JA4 sorts and stays stable. A prefix such
as `t13d1516h2_8daaf6152771_*` targets a client family by its version, counts
and ciphers.

### Rates

`sustained-rate` meters every flow in one-second slots of the packet clock.
A slot below the rate, or a second with no packets, starts the count again.
The rule fires on the first packet after the window fills, and only on flows
that do not carry it already, so once its `hold_secs` runs out a flow still
going fast is caught again after another window. `upload` means packets
sent by the `local` side. The meter counts what reaches the box, before any
enforcer drops it.

### Protocols

`wireguard` matches the handshake initiation: message type 1, three zero
bytes, 148 bytes in all. `openvpn` matches the client's hard reset (opcode
7 or 10, key id 0) over UDP, or over TCP behind its two-byte length.
Obfuscated forks such as AmneziaWG change exactly these bytes.
`bad-handshake`: a whole TLS handshake record that is not a ClientHello.

`fully-encrypted` judges only the first payload the client sends in a
flow, and only when no protocol is recognised in it. The payload counts
as random unless one of the exemptions of Wu et al. (USENIX Security
2023) applies: on average fewer than 3.4 or more than 4.6 bits set per
byte, more than half printable, or a run of more than 20 printable
bytes; six printable bytes at the start did not help in the
[field study](field-study/classifier.md). An HTTP request line exempts it
too. `repeat = { after, window_secs, hold_secs }` makes a match count only
after more than `after` such flows reach one server port within
`window_secs`; the port then stays flagged for `hold_secs` after the last.

### Handshake bursts

`hello-burst` keeps, per rule, the times of recent ClientHellos for each
server address, SNI and JA4. The hello that brings the count within the
window to `count` fires the rule on its own flow. Combine it with a short
`ban` to cut the server's other connections too, as the reported freeze
does.

## Bans

A rule with a `[rule.ban]` table puts the remote address of the flow it
fires on onto a list kept by the whole box. Once the ban starts, every
flow to a banned address, new or open, gets the `block-address` treatment
(a `banned` event), until the ban runs out.

| Key | Default | Meaning |
|---|---|---|
| `secs` | required | how long the ban lasts |
| `after_secs` | `0` | delay between the trigger and the ban, for lists that reach boxes later |
| `prefix_v4`, `prefix_v6` | `32`, `64` | prefix banned around the address |
| `transport` | both | `tcp` or `udp` to cut only that transport |
| `allow_icmp` | `false` | let pings through |
| `widen_after` | `0` (never) | once this many addresses inside the wider prefix are banned by the rule, ban the wider prefix |
| `widen_v4`, `widen_v6` | `24`, `48` | the wider prefix |

```toml
[rule.ban]
after_secs = 600
secs = 2592000
allow_icmp = true
widen_after = 2
```

## Actions

| `kind` | Keys | Effect |
|---|---|---|
| `rst-response` | `hold_secs` | remote TCP packets lose their payload and become RST/ACK; remote UDP drops; local packets pass |
| `drop-after` | `packets`, `hold_secs` | that many more packets pass, then all drop |
| `drop` | `hold_secs` | every packet drops, the trigger included |
| `drop-payload` | `hold_secs` | packets with data drop; the TCP handshake and bare ACKs pass |
| `throttle` | `rate_bytes`, `burst_bytes` (3000), `hold_secs`, `direction` (`both`) | token-bucket policing of `direction`; excess drops, the other direction passes |
| `freeze-after` | `bytes` or `packets`, `direction` (`download`) | `direction` passes up to the budget of payload bytes or packets with data, then drops for the rest of the flow; `both` counts and freezes both ways |
| `block-address` | `allow_icmp` (false) | local packets to the address drop; local replies to connections it opened become RST/ACK |

`hold_secs` is an idle timeout: the block is forgotten once the flow is quiet that long.

## Example

```toml
[profile]
name = "my-isp"
[network]
local = ["10.0.0.0/8"]
[[rule]]
id = "sni-block"
title = "SNI block"
[rule.trigger]
kind = "sni"
domains = ["example.org"]
[rule.action]
kind = "rst-response"
hold_secs = 75
```
