# Community reports, 2024–2026

Field reports from operators and users, not measurements. Thresholds vary by
operator, region and week, and many "TSPU" incidents overlap with DDoS
waves, hoster rate limits and CDN account bans. Sources:

- [net4people/bbs#490](https://github.com/net4people/bbs/issues/490), the
  first public write-up of the freeze to foreign hosting.
- [Bedolaga Social Club knowledge base](https://github.com/Rxflex/BedolagaBD)
  (CC BY-SA 4.0): a year of chat reports, each with a message id. Paths below
  are relative to its `docs/` folder.

## Behaviours

| Behaviour | Reported trigger and effect | In the model | KB pages |
|---|---|---|---|
| Freeze after 16–20 KB | TCP to flagged foreign hosting (Hetzner, OVH, DigitalOcean, Contabo, Vultr, AWS, free Cloudflare); handshake and ICMP work, the server side goes silent after about 16–20 KB. Some reports count 16–20 *packets*, 25 on T2, and a separate 6–7 KB tier | `freeze-after` with `bytes` or `packets`, `destination` trigger | `08-хронология/2026-06.md` … `2026-12.md` |
| Per-address ban | Mostly /32 since late August 2026 (earlier /24), /64 for IPv6; widened to the /24 once one or two addresses are flagged (November 2026); TCP and often UDP dropped; ICMP frequently still answers; bans arrive in waves minutes to a day after the server is flagged and run out after days to months | `ban` on any rule (`after_secs`, `widen_after`, `transport`, `allow_icmp`); `block-address` for fixed lists | `03-обход-тспу/итоги.md` |
| Whitelist mode | Mobile default-deny; only listed networks reachable; lists differ per operator and change at /26–/31 granularity; switched on by region and time of day ("from 11 in the morning" in Siberia, May 2026; "not 24/7", June 2026); DPI still runs on allowed traffic | `outside` trigger stacked with DPI rules; `active` hours, `utc_offset`, `extends`; `mobile-siberia-2026.toml` | `03-обход-тспу/бс-подсети.md`, `05-хостинги/бс-подсети.md` |
| Large ClientHello | ClientHellos with post-quantum key shares exceed one segment; SNI blocking still works on them; ClientHello fragmentation worked for about two days in November 2026, then stopped | `inspection.reassembly_bytes` | `08-хронология/2026-08.md`, `2026-11.md` |
| Stale uTLS fingerprint | Old Chrome fingerprints from Xray/uTLS blocked from May 2026; current Chrome and Safari pass | `tls-fingerprint`, `fingerprint-2026.toml` | `03-обход-тспу/детект-fingerprint.md` |
| Active certificate spoofing | Suspected Reality handshakes answered with the real certificate of the masquerade site | roadmap | `03-обход-тспу/детект-fingerprint.md` |
| ClientHello cut on TCP/443 | About 30 % of connections for hours; other ports pass | `client-hello` with `share`, `ports`, `sticky_secs`; `hello-cut-2026.toml` | `08-хронология/2026-10.md` |
| Port-specific UDP blocks | UDP/443 cut while UDP/8443 works on some operators; TCP and UDP policy flips week to week | `transport` and `ports` on any rule; `hello-cut-2026.toml` | `05-хостинги/тспу-регионы.md` |
| Daytime throttling | VPN hosting in Germany, Finland and the Netherlands slowed during the day, down to about 500 kbit/s; nights fine (December 2025) | `throttle` with `active` hours; `daytime-throttle-2025.toml` | `08-хронология/2025-12.md` |
| VPN handshakes | WireGuard and OpenVPN cut by their first packet since 2023; AmneziaWG changes the header and was blocked in waves in 2026 | `protocol` trigger; `base/tspu-2026.toml` | `03-обход-тспу/тспу-серверное.md` |
| Fully encrypted traffic | Shadowsocks banned on most providers since April 2026; random-looking payloads cut by operator and port; protocol-like prefixes pass (net4people#363) | `protocol` with `fully-encrypted` | `02-транспорты/shadowsocks.md` |
| Parallel handshake freeze | More than three hellos with one SNI and fingerprint to one server in 60 s freeze its TLS for about 120 s (Habr 1044396) | `hello-burst` with a short `ban` | not in the KB |
| SNI allow list on mobile | The same address passes with a listed SNI and freezes at about 16 KB otherwise (Habr 1008164); Megafon checks that the SNI fits the address (October 2026) | `sni-outside` with `remote`; `tspu-2026-mobile.toml` | `08-хронология/2026-10.md` |
| Upload shaping | Sustained uploads capped (for example to 200 Mbit/s after 10 minutes) on some regions and operators; downloads untouched | `sustained-rate` trigger, `throttle` with `direction = "upload"`; `upload-shaping-2026.toml` | `03-обход-тспу/хронология.md` |

## Circumvention, and what it defeats

| Method | Defeats | Why |
|---|---|---|
| Russian bridge or cascade (client → Russian server → foreign exit) | freeze, bans, whitelist | the device sees a domestic flow; the foreign leg is server-to-server |
| CDN fronting through whitelisted Russian CDNs | whitelist, bans | the client talks to an allowed edge address |
| Own site on the same address (selfsteal) | SNI/address mismatch bans, active probing | the SNI resolves to the server, probes see a real site |
| XHTTP, gRPC, multiplexing | flow-shape classifiers, CDN WAFs | traffic looks like ordinary HTTP requests |
| Non-standard ports | port-443-only classifiers | they do not look at other ports |
| ClientHello fragmentation | devices without reassembly | the SNI is not in one segment; fails once the device reassembles |
| Fingerprint change | stale uTLS fingerprint blocks | the hello no longer matches the blocked signature |

## Open questions

- Freeze: bytes or packets, and per direction or both? From one Russian
  datacenter: about 25 packets with data, both directions together, any
  size ([the field study](../field-study/README.md)).
- Freeze scope: from the same datacenter only flows opened from inside
  are frozen, and only towards foreign hosting (Hetzner, Vultr, OVH).
- Fully encrypted traffic: not random per flow but a flag per server port,
  raised by the third such flow within seconds.
- Whitelist: pure L3, or can a listed SNI exempt an address?
- Ban trigger: traffic volume, protocol detection or SNI mismatch?
- Is the TCP/UDP policy per operator or pushed centrally?

Report a new observation with the *Behaviour report* issue template.
