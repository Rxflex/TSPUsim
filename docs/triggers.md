# Triggers

What starts a rule: the `[rule.trigger]` table of a profile. The rest of the
format is in [configuration.md](configuration.md).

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
`substring`. Names are compared without regard to case unless the list
sets `case_sensitive = true`.

QUIC Initial packets are encrypted with keys derived from the destination
connection ID (RFC 9001 §5.2), so the DPI can decrypt them. CRYPTO frames
are joined in any order within one packet. A post-quantum ClientHello, as
sent by current browsers and aioquic, needs two Initials; without
`reassembly_bytes` its SNI is not read. Whether the real device joins
Initials is not known. Draft-29 Initials are read as well; v2 is not.

## Fingerprints

Every ClientHello the DPI reads, over TCP or QUIC, gets a JA3 hash
(Salesforce) and a JA4 (FoxIO, BSD-3-Clause); the event stream prints both,
so `tspusim analyze` tells you what to put into a rule. Values were checked
against Wireshark 4.2 on curl, Python and aioquic hellos. For QUIC the JA4
starts with `q`, as the JA4 specification says; Wireshark 4.2.2 prints `u`
there. JA3 keeps wire order, so it changes on every connection of a client
that shuffles extensions (Chrome); JA4 sorts and stays stable. A prefix such
as `t13d1516h2_8daaf6152771_*` targets a client family by its version, counts
and ciphers.

## Rates

`sustained-rate` meters every flow in one-second slots of the packet clock.
A slot below the rate, or a second with no packets, starts the count again.
The rule fires on the first packet after the window fills, and only on flows
that do not carry it already, so once its `hold_secs` runs out a flow still
going fast is caught again after another window. `upload` means packets
sent by the `local` side. The meter counts what reaches the box, before any
enforcer drops it.

## Protocols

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

## Handshake bursts

`hello-burst` keeps, per rule, the times of recent ClientHellos for each
server address, SNI and JA4. The hello that brings the count within the
window to `count` fires the rule on its own flow. Combine it with a short
`ban` to cut the server's other connections too, as the reported freeze
does.

