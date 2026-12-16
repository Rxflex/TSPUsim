# Published measurements

The model's defaults come from two peer-reviewed measurement studies. Each
row names the parameter in a profile that reproduces the finding.

## Xue et al., TSPU: Russia's Decentralized Censorship System (IMC 2022)

[ACM DL](https://dl.acm.org/doi/10.1145/3517745.3561461) ·
[PDF mirror](https://jedcrandall.github.io/courses/cse548spring2024/tspu-imc22.pdf)

| Finding | Where | In the model |
|---|---|---|
| SNI-I: after a ClientHello with a listed SNI, remote→local packets lose their payload and become RST/ACK; TTL, sequence and ack numbers stay | §5.2 | `action.kind = "rst-response"` |
| SNI-II: for some out-of-registry domains, 5–8 more packets pass, then both directions drop | §5.2 | `action.kind = "drop-after"`, `packets` |
| SNI-III: 26 Feb–4 Mar 2022, policing to about 600–700 B/s by dropping excess packets | §5.2 | `action.kind = "throttle"` |
| SNI-IV: a backup filter that drops everything, ClientHello included, when SNI-I fails after an incoming SYN | §5.2, §5.3.2 | `when = "role-confused"`, `action.kind = "drop"` |
| QUIC: UDP to port 443, payload ≥ 1001 bytes, plaintext version `00 00 00 01`, sent from the local side; the flow then drops both ways. Draft-29 and other versions pass | §5.2 | `trigger.kind = "quic-v1"` |
| IP blocking: local→address dropped; if the address opens the connection, local replies become RST/ACK; ICMP dropped | §5.2 | `trigger.kind = "destination"`, `action.kind = "block-address"` |
| Only sequences started by the local side trigger blocking | §5.3.2 | `inspection.local_initiator_only` |
| A remote SYN after the local one (split handshake, simultaneous open) evades SNI-I | §5.3.2 | tracker flag `role_confused` |
| Timeouts: SYN-SENT 60 s, SYN-RECEIVED 105 s, ESTABLISHED 480 s; blocks held 75 s (SNI-I), 420 s (SNI-II, QUIC), 40 s (SNI-IV) | Table 2 | `[conntrack]`, `hold_secs` |
| IP fragments are buffered and forwarded unreassembled; overlaps, more than 45 fragments or 5 s without the last one discard the packet | §5.3.1 | not modelled yet (fragments pass) |

## Xue et al., Throttling Twitter: An Emerging Censorship Technique in Russia (IMC 2021)

[PDF](https://censorbib.nymity.ch/pdf/Xue2021a.pdf)

| Finding | Where | In the model |
|---|---|---|
| A ClientHello with a Twitter SNI triggers policing to about 130–150 kbit/s in both directions; excess packets are dropped | §6.1 | `action.kind = "throttle"`, `rate_bytes = 16250` |
| A ClientHello sent by the server also triggers | §6.2 | `inspection.inspect_remote` |
| An unparseable packet over 100 bytes stops inspection; valid TLS or shorter junk keeps it going for 3–15 more packets | §6.2 | `inspection.unknown_abort_bytes`, `inspection.window` |
| The throttler parses ClientHello fields; inconsistent record, handshake or TCP lengths blind it: it does not reassemble | §6.2 | strict parser, `inspection.reassembly_bytes = 0` |
| Early substring matching made `t.co` hit `microsoft.com` and `reddit.com` | §6.3 | `match = "substring"` |
| Bypasses: prepend a TLS record (CCS), split the ClientHello over TCP segments, idle about 10 minutes, a junk packet over 100 bytes with low TTL | §7 | reproducible in the lab with `lab/probe.py` |

## Later work

- Heitmann et al., *On Russia's Early Introduction of QUIC SNI Censorship*,
  FOCI 2026 ([page](https://www.petsymposium.org/foci/2026/foci-2026-0010.php)):
  TSPU moved from the blanket QUIC v1 fingerprint to SNI-based QUIC blocking
  between May 2022 and July 2023; QUIC v2 passed in 2026 measurements.
  Modelled by the `quic-sni` trigger, which decrypts client Initials
  (`quic-sni-2023.toml`).
