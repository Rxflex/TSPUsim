# TSPU as a device

The other research notes describe what the DPI matches. This page is about
the box itself: who owns it, where it sits, how it is controlled and how it
fails. These facts decide what a subscriber sees as much as the rules do.

Each claim carries a confidence tag:

| Tag | Meaning |
|---|---|
| **M** | measured in a peer-reviewed study |
| **O** | official document or vendor material |
| **C** | first-hand community or operator account |
| **J** | journalism, often from anonymous sources |

Main sources: Xue et al., IMC 2022 ([paper](https://dl.acm.org/doi/10.1145/3517745.3561461));
D. Kuznetsov, *TSPU and You*, Critical Infrastructure Lab, Sept 2026
([PDF](https://www.criticalinfralab.net/wp-content/uploads/2026/10/TSPU-and-You_WEB_2026-09.pdf));
the posts of ISP engineer Pavel Vasiliev on installing and running a box
([install](https://pavel.su/telecom/setting-up-tspu/), [one year](https://pavel.su/telecom/tspu-1-year/),
[transit](https://pavel.su/telecom/tspu-as-a-threat/));
Human Rights Watch, [*Disrupted, Throttled, and Blocked*](https://www.hrw.org/report/2025/07/30/disrupted-throttled-and-blocked/state-censorship-control-and-increasing-isolation), 2025.

## Contents

- [Who owns and runs it](#who-owns-and-runs-it)
- [Hardware](#hardware)
- [Where it sits](#where-it-sits)
- [Bypass and failure](#bypass-and-failure)
- [Control plane](#control-plane)
- [Fingerprints of the box](#fingerprints-of-the-box)
- [What TSPUsim models](#what-tspusim-models)
- [Gaps](#gaps)

## Who owns and runs it

- Federal law 90-FZ (2019) lets the regulator manage the public network
  centrally through boxes installed at operators. Government decrees 126 and
  127 (2020) set the rules for installing them and for central management. **O**
- The operator gets the box free of charge but does not own it. ГРЧЦ owns
  it, its unit ЦМУ ССОП runs every box remotely, and the integrator ДЦОА
  installs and services them. **O/J**
- Operators provide rack space, power and access. They may not disconnect
  the box: fines apply, and since December 2024 compliance is a licence
  condition. **O/J**
- This is separate from SORM, the lawful-interception system that operators
  buy and run themselves. TSPU is supplied and operated by the state. **J**

## Hardware

- The DPI platform is RDP.RU EcoFilter / EcoSGE, rated at 24–200 Gbit/s
  per box, with a packet broker in front of it. **O (vendor)**
- The 2021 kit also included servers, a switch, an optical bypass switch
  and a crypto gateway for the management link. Since 2023 domestic parts
  have replaced the imported ones. **J/O**
- In October 2025 there were about 1,400 nodes carrying 132 Tbit/s. The
  2025–2030 budget is 59 bn roubles, raised to about 84 bn in March 2026. **O/J**

## Where it sits

- The box is **in-path** ("в разрыв"), not on a mirror port: it drops and
  rewrites packets. **M/C**
- It is a **transparent L2 bridge**. It has no IP address on the data path
  and adds no traceroute hop. Packets it injects copy the TTL, sequence and
  acknowledgement numbers of the packet they replace. **M/C**
- It is placed after the subscriber gateway (BRAS/BNG), toward the core.
  The 2019 guidance preferred it before NAT, which gives it per-subscriber
  addresses. **O/C**
- In IMC 2022 the box was within 3 hops of every Russian vantage point, and
  over 69% of the boxes found remotely were within 2 hops of the
  destination. **M**
- **Asymmetric routing** puts a second box on some paths. That box sees
  only the upstream direction. It takes the first packet it sees as the
  client, so a Russian host's SYN/ACK makes that host the "client". This
  causes both over-blocking and under-blocking. **M**
- Small ISPs are often filtered by a box inside their upstream provider.
  Transit traffic is filtered too. **M/C**
- In 2022, data-centre networks saw little interference. Since 2025 they
  are affected too (the 16 KB freeze, whitelist mode). **M/C**

## Bypass and failure

- Each link has an optical bypass switch. A power loss or link fault puts
  that link into bypass, and filtering stops entirely. The switchover takes
  about 3 s of link down/up, which can drop BGP sessions. **C**
- Only ЦМУ ССОП can return a link to filtering, without telling the
  operator. **C**
- Failures can also go the other way. In Yaroslavl, November 2023, a box
  that was switched back after a power loss dropped about 90% of traffic
  for hours and did not notice. The operator had to phone the regulator. **C/J**
- **Overload.** Several outlets reported in March 2026 that overloaded
  nodes fell back to bypass and blocked resources opened. This followed a
  surge to about 40,000 new rules a day, against the usual 10–15 thousand.
  The regulator denies it. **J**

## Control plane

- Rules are pushed centrally to every box. Operators cannot see the
  configuration, the rules or a changelog. **C/O**
- The 2021 Twitter throttling and the 2022 blocks started at the same time
  on every ISP. VPN signatures arrive in waves, and later waves follow
  client fixes within weeks. **M/J**
- Rules differ between boxes, regions and access types (mobile or fixed),
  and different software versions run at the same time. **C/J**
- There are about 2.5 million rules in total. **J**
- **Exemptions.** ЦМУ ССОП keeps a protocol exemption list of organisation
  addresses. It held 75,000 entries in April 2025. **O**
- **Whitelist mode** denies everything by default and allows a list of
  resources. It is turned on per region, usually during drone alerts; by
  November 2025 it had been used in 57 regions. It works on IP addresses:
  an allowed SNI on a foreign address does not help. **J/M-lite**

## Fingerprints of the box

| Fingerprint | What you see | Source |
|---|---|---|
| No hop, TTL kept | traceroute unchanged; injected RST/ACK has the server's TTL | IMC 2022 §5.2 **M** |
| Fragment buffering | fragments arrive only after the last one is sent, not reassembled | IMC 2022 §5.3.1 **M** |
| 45-fragment limit | 45 fragments pass, 46 are all lost; Linux accepts both | IMC 2022 §5.3.1, §7.2 **M** |
| Duplicate fragment | the whole queue is lost; RFC 5722 hosts ignore the duplicate | IMC 2022 §7.2 **M** |
| Fragment timeout | an incomplete queue is lost after about 5 s | IMC 2022 §5.3.1 **M** |
| Fragment TTL rewrite | later fragments leave with the first fragment's TTL | IMC 2022 §5.3.1 **M** |
| Conntrack timeouts | 60 / 105 / 480 s | IMC 2022 Table 2 **M** |
| ICMP passes, TCP fails | ping and mtr work while connections stall | community **C** |
| Bypass flap | a 3 s outage, then no filtering at all | operator account **C** |

## What TSPUsim models

| Behaviour | Where |
|---|---|
| Fragment queues: buffering, 45-fragment limit, duplicate and overlap drop, 5 s timeout, TTL rewrite | `[fragments]`, `tspu-core::fragment` |
| Capacity with fail-open or fail-closed above it | `[device] capacity_pps`, `overload` |
| Exemption list | `[device] exempt` |
| A box that sees one direction and takes a SYN/ACK as the opening packet | `[device] sees`, `asymmetric-2022.toml`, `lab/echo.py` |
| Bypass switch: outage, bypass, central restore, silent fault | `[device] schedule`, `inline --control`, `faulty-link.toml` |
| Injected RST/ACK keeps TTL, seq and ack | `packet::to_rst_ack` |
| Whitelist by address | `whitelist-mobile.toml` |
| Detecting the box by fragments | `lab/detect.py` |

Planned (see the [roadmap](../roadmap.md)): versioned rule pushes from a central controller, schedules that switch to
whitelist mode, and profile inheritance by operator and region.

## Gaps

No reliable public source covers: the latency a box adds, MTU or MSS
effects, how it handles IPv6 fragments, a fixed time-of-day schedule for
whitelist mode, or a confirmed fail-open under DDoS. The model passes IPv6
fragments through untouched.
