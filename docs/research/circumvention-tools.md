# Circumvention tools and what they tell us about the device

Tools that work in Russia encode years of trial and error: each technique
only exists because some deployed TSPU falls for it. This page reads them as
evidence about the device.

## zapret-discord-youtube

[flowseal/zapret-discord-youtube](https://github.com/flowseal/zapret-discord-youtube)
(MIT) packages winws2 from [zapret](https://github.com/bol-van/zapret) by
bol-van (MIT) with WinDivert and Lua desync scripts for Windows. Its
`general*.bat` files are 26 strategies that differ only in their desync
chains. We read the repository as data; nothing from it is copied or run
here.

### What it intercepts

Outgoing TCP 80, 443 and Cloudflare's alternative HTTPS ports (2053, 2083,
2087, 2096, 8443), UDP 443 (QUIC), and Discord voice (UDP 19294–19344 and
50000–50100, matched as Discord IP discovery or STUN). Targets come from
domain lists (Discord, YouTube and Google video, Cloudflare services, DoH
resolvers) and an optional set of about 33 000 hosting and CDN prefixes.
The bundled test script checks for the 16–20 KB freeze, which independently
confirms the `freeze-after` behaviour.

### Techniques and the weakness each one relies on

| Technique | On the wire | DPI weakness it needs | In TSPUsim |
|---|---|---|---|
| `fake` with `repeats=6` | several decoy ClientHellos (SNI of allowed Russian or Google services) before the real one | the first ClientHello decides the flow, and the DPI believes packets the server rejects | `decide_on = "first-hello"`; lab: `probe.py --fake` |
| fooling `tcp_ts=-600000` | the decoy carries a TCP timestamp far in the past; the server's PAWS check drops it | the DPI does not track TCP timestamps | the model never reads TCP options: every fake is believed |
| fooling `tcp_seq` / `tcp_ack` | the decoy has a wrong sequence or acknowledgement number; the server drops it | the DPI does not check sequence windows | sequence numbers are not tracked; lab: `--fool badseq` |
| TTL fooling (zapret generally) | the decoy's TTL expires between the DPI and the server | the DPI sits a few hops before the server | lab: `--fool ttl=1`, queued before routing |
| `multisplit`, `fakedsplit`, split at the SNI | the real ClientHello cut into several TCP segments | no reassembly | `reassembly_bytes = 0`; lab: `--split N` |
| `multidisorder`, `seqovl` | segments sent out of order, or with an overlapping prefix that the server trims | reassembly in arrival order, or no overlap handling | partly: the model joins segments in arrival order only |
| `hostfakesplit` | the host name split with a fake host segment in between | arrival-order reassembly reads the fake host | partly, as above |
| fake QUIC Initials | decoy QUIC v1 Initials before the real one | a per-flow decision on the first Initial | yes: `quic-sni` with `decide_on = "first-hello"`; see the lab's QUIC section for the freeze interaction |
| `--out-range=-n3` | desync only on the first 2–4 packets | the device decides within the first few packets | consistent with `window = 8` |

The decoy SNIs are Russian services (ya.ru, mail.ru, ozon.ru, sferum.ru),
which suggests the device trusts flows that open with an allowed name.
Strategies that use fakes without any split work on some ISPs, so on those
networks the first ClientHello settles the flow. Strategies that need
splits or disorder point to devices that reassemble.

## Results in the lab

`lab/probe.py` reproduces the fake-hello technique from Linux: it opens a
normal connection, injects one or more decoy ClientHellos through a raw
socket with a random sequence number (`--fool badseq`) or a short TTL
(`--fool ttl=N`), then sends the real ClientHello. See [lab.md](../lab.md)
for the table of results.

## Not modelled yet

From the analysis of the strategies, in rough order of value:

1. Sequence-aware reassembly with an overlap policy (first or last copy
   wins), to make `seqovl` and `multidisorder` succeed or fail for the right
   reason.
2. DPI-side checks the device may or may not make: TCP checksum, sequence
   window, timestamps, MD5 option (`[inspection]` switches).
3. Done: a per-flow decision on the first QUIC Initial, with QUIC SNI.
4. First-datagram UDP signatures (Discord IP discovery, STUN) on voice
   ports.
5. SYN payloads (`syndata`).
