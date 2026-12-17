# Rules that depend on the server's network

*[Русская версия](hosting.ru.md)*

Some of the box's rules look at where the server is. Foreign hosting
providers, the networks people rent VPN servers from, get treatment that
Cloudflare or Google do not.

## The 25-packet freeze

### What we saw

12-second downloads from the VPS, with the same downloads from France as
the control:

| Server | From Russia | From France |
|---|---|---|
| Vultr speed test, Frankfurt | stopped at 16,384 B (no SNI) or 24,923 B; with curl, headers and no body | full speed |
| Hetzner speed test, Falkenstein and Nuremberg | 0 B of body after the TLS handshake | 100 MB |
| our server at OVH, France | every flow stopped after about 25 packets with data | full speed |
| Cloudflare | 50 MB | |
| Fastly | 27 MB | |
| Google | 151 MB | |
| AWS S3 | 26 MB | |
| Selectel (Russian) | 105 MB | |

The connection never closes: no RST, no FIN, it just goes quiet. The
client waits until its own timeout.

### What it counts

On our server we chose the packet sizes, with GRO off on the VPS so the
capture showed packets as they arrived:

| Flow | What got through |
|---|---|
| download in 1,446-byte segments | the request, then 24 segments (34,704 B) |
| download in 275-byte segments | the request, then 24 segments (6,600 B) |
| upload of 1,400-byte packets, server silent | the request and 24 packets (33,618 B) |
| upload of 300-byte packets, server silent | the request and 24 packets (7,218 B) |
| upload with a reply to every packet | 12 packets each way |
| UDP datagrams with an echo, high port | 12 each way, then nothing |

The box counts **packets that carry data, both directions together**, and
lets about 25 through whatever their size. Then both directions go
silent, for TCP and UDP alike. Pure ACKs do not count. A byte budget would
have given the same byte count for both segment sizes; it did not.

### Which flows

| Flow | Frozen |
|---|---|
| opened from Russia to the foreign server | yes |
| opened from France to the Russian VPS (300 KB in 1,400-byte and 300-byte chunks) | no, completed |

Only flows opened from inside are frozen. That is the new
`opened_by = "local"` on the rule.

### In the profile

```toml
[[rule]]
id = "freeze-25"
opened_by = "local"
[rule.trigger]
kind = "destination"
subnets = ["198.51.100.0/25"]   # stand-in for the hosting ranges
[rule.action]
kind = "freeze-after"
packets = 25
direction = "both"
```

Which networks are on the list we only know by sampling: Hetzner, Vultr
and OVH are; Cloudflare, Fastly, Google, AWS S3 and Selectel are not.
Linode could not be tested (it did not answer from France either).
DigitalOcean's speed test names no longer resolve.

## Names that lift the freeze

The freeze is not for every flow to foreign hosting. A TLS 1.3 session to
our OVH server, 300 KB down in 1,400-byte records, ten seconds, by the name
in the SNI (probe `disguise`, repeated three times for the surprising ones):

| SNI | Result |
|---|---|
| `www.samsung.com`, `img.samsung.com`, `a.b.samsung.com` | all 300 KB, never frozen |
| `www.nvidia.com`, `intel.com`, `www.intel.com`, `www.dell.com`, `www.sony.com`, `www.asus.com`, `www.lenovo.com`, `www.oracle.com`, `www.cisco.com`, `www.tesla.com`, `www.twitch.tv` | not frozen |
| `wikipedia.org`, `www.` and `ru.wikipedia.org`, `bing.com`, `www.bing.com`, `youtube.com`, `www.youtube.com`, `avito.ru`, `www.avito.ru`, `tinkoff.ru`, `www.tinkoff.ru` | not frozen |
| no SNI, `example.com`, `example.org`, a random name, the server's own name | frozen after 18 records |
| `www.paypal.com`, `www.lovelive-anime.jp`, `cloudflare.com`, `discord.gg`, `www.speedtest.net`, `www.instagram.com` | frozen |
| `sberbank.ru`, `rutube.ru`, `max.ru`, `web.max.ru`, `kinopoisk.ru`, `x5.ru`, `speedtest.selectel.ru` | frozen |
| `WWW.SAMSUNG.COM`, `Www.Samsung.Com` | frozen, three times out of three |

Eighteen records of 1,400 B plus the handshake are the same ~25 packets as
the plain download. So there is a second list, of names that **spare** a
flow from the freeze. It is matched on subdomains (`*.samsung.com`) and,
unlike the SNI blocklist, **case-sensitively**: the upper-case spelling of a
spared name is frozen, while `TWITTER.COM` is blocked like `twitter.com`.

The same list works over the other carriers. A QUIC Initial with
`www.samsung.com` or `www.nvidia.com`, then 39 more datagrams on the flow:
all 40 echoed; with `example.com`, 12. An HTTP request with
`Host: www.samsung.com`, then 39 echoes: all 40; with `example.com`, 12.

The bare names behave differently: `samsung.com` and `nvidia.com` are
dropped at the hello like the borrowed names below, while `www.samsung.com`
and `www.nvidia.com` are spared. `samsung.com.ru`, a name that belongs to
nobody, was dropped too, three times; we have no rule that explains it.

In the profile: `spare` on `freeze-25` (case-sensitive), and
`sni-address-apex` for the two bare names.

## Tunnels on foreign hosting

What this means for tools that dress as TLS or QUIC, from the box's side.
None of this depends on the tool: the box sees a hello and then encrypted
records.

| Setup | What the box does |
|---|---|
| Reality with a target on the borrowed list (`www.microsoft.com`, `dl.google.com`, `www.apple.com`) | drops the hello, over TCP and QUIC |
| Reality with a target on the spare list (`www.samsung.com`) | lets it through and never freezes it |
| Reality with a target on neither list (`www.paypal.com`, `www.lovelive-anime.jp`) | lets the hello through, freezes the flow after ~25 packets |
| SelfSteal: the server's own name, its own certificate | the name is on no list: frozen after ~25 packets |
| Trojan, ShadowTLS, plain TLS with any other name | as above, by name |
| Hysteria, TUIC and other QUIC tunnels | the same lists, read from the QUIC Initial |
| WireGuard, OpenVPN, AmneziaWG over UDP | no name to spare them: frozen after 12 datagrams each way |
| Shadowsocks and other random-looking payloads | the per-port flag on the third flow ([classifier.md](classifier.md)), then the freeze |

The freeze counts per flow: a new source port starts again at zero (a
second UDP flow right after the first got its 12 datagrams too). Tools that
spread a session over many short flows keep working at a lower rate; the
classifier's flag then catches those that look random.

## Borrowed names on foreign hosting

Tools like Reality and many VPN setups put a well-known name in the SNI
while connecting to their own server. The box checks for that, on the same
networks as the freeze.

ClientHellos to Hetzner's and Vultr's speed test addresses and to our
server, on 443 and on a high port (47801):

**Dropped**

| Group | Names |
|---|---|
| Russian | `vk.com`, `ok.ru`, `ya.ru`, `yandex.ru`, `mail.ru`, `ozon.ru`, `dzen.ru`, `gosuslugi.ru`, `wildberries.ru` |
| Google | `google.com`, `www.google.com`, `dl.google.com` |
| Apple, Microsoft | `apple.com`, `www.apple.com`, `gateway.icloud.com`, `microsoft.com`, `www.microsoft.com` |
| Others | `github.com`, `amazon.com`, `yahoo.com`, `www.amd.com`, `addons.mozilla.org`, `cdn.jsdelivr.net` |

**Passed**

| Group | Names |
|---|---|
| Russian | `sberbank.ru`, `rutube.ru`, `max.ru`, `avito.ru`, `kinopoisk.ru`, `tinkoff.ru`, `x5.ru`, `speedtest.selectel.ru` |
| Hardware and software vendors | `www.samsung.com`, `www.nvidia.com`, `www.intel.com`, `www.dell.com`, `www.sony.com`, `www.asus.com`, `www.lenovo.com`, `www.oracle.com`, `www.cisco.com` |
| Others | `www.tesla.com`, `www.twitch.tv`, `www.paypal.com`, `www.lovelive-anime.jp`, `cloudflare.com`, `wikipedia.org`, `bing.com`, `youtube.com`, `discord.gg`, `example.com`, `example.org`, a random name, no SNI |

The same dropped names pass towards 1.1.1.1, Selectel, Fastly and AWS. So
the rule is a list of names that should never be served from foreign
hosting, not a check of each name against its real addresses: names off
the list pass from anywhere.

Unlike the SNI blocklist, this check is not tied to port 443 (it worked on
47801 and 47806), and it reads QUIC Initials too: `www.microsoft.com` and
`dl.google.com` in a QUIC v1 Initial were dropped. December runs added
`www.amazon.com`, `www.apple.com`, `yandex.ru`, `ozon.ru`, `www.ozon.ru`,
`gosuslugi.ru`, `www.whatsapp.com`, `web.telegram.org` and
`rr1.googlevideo.com` to the dropped names. Flows from France to the Russian VPS were checked too: `vk.com`
was dropped twice, `microsoft.com` once out of two. Popular Reality
targets such as `www.microsoft.com` and `dl.google.com` are on the list;
`www.lovelive-anime.jp` and the vendor sites above were not.

In the profile: `sni-address`, a `sni` trigger with the dropped names,
scoped to the same stand-in range as the freeze.

## A server whose data never passes

OVH's public test server (`proof.ovh.net`) accepted TCP connections on 80
and 443, but no payload passed in either direction: not a request, not
the server's banner. The handshake goes through, the data does not. In
the profile: the new `drop-payload` action on `data-ban`.
