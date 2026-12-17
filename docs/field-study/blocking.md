# Name blocking: SNI, Host, QUIC, YouTube and ECH

*[Русская версия](blocking.ru.md)*

The box reads the server name a client asks for and drops the flow when
the name is on a list. There are several lists and each applies in a
different place. All of them drop silently: the packet that carries the
name never reaches the server, and from then on nothing in the flow does
(see [parsing.md](parsing.md#what-a-block-covers)).

## Where the SNI list applies

ClientHellos with `twitter.com` and with `example.com`, to Cloudflare
(1.1.1.1) and to our French server on every port it listened on:

| Server port | `twitter.com` |
|---|---|
| 443 | dropped |
| 8443, 2053, 2083, 2087, 2096 (Cloudflare's other TLS ports) | passes |
| 8080, 8880 | passes |
| 853 (DoT) | passes |
| high ports (e.g. 47801, 22022) | passes |
| 80 | dropped, but so is `example.com`: see [TLS on port 80](#tls-on-port-80) |

The SNI list is bound to the server port 443, not to the address and not
to "anything that looks like TLS". A service moved to another port is out
of its reach. Flows opened from outside towards a Russian server on 443
were not checked against this list either: a `twitter.com` hello sent from
France to the VPS passed.

In the profile: `ports = [443]` and `opened_by = "local"` on `sni-block`.

## How names are matched

| SNI sent | Result | What it shows |
|---|---|---|
| `twitter.com`, `api.twitter.com`, `a.b.c.twitter.com` | dropped | subdomains at any depth |
| `TWITTER.COM`, `Twitter.Com` | dropped | case-insensitive |
| `twitter.com.` | dropped | a trailing dot is stripped |
| `wwwtwitter.com`, `xtwitter.com` | passes | suffix only on a label boundary |
| `twitter.com.example.org` | passes | the name must end in the listed one |
| `twitter.co` | passes | no fuzzy match |
| `twitter.com:443` | passes | the name is taken literally |
| no SNI at all | passes | |

That is the model's default `suffix` matching. The one exception is
`googlevideo.com`: its subdomains are dropped but the apex passes, so the
profile lists `.googlevideo.com` with `match = "substring"`.

## The SNI list

Tested on 443 towards 1.1.1.1 (an address on no list), so only the name
decided.

**Dropped**

| Group | Names |
|---|---|
| X / Twitter | `twitter.com`, `x.com`, `t.co`, `twimg.com` |
| Meta | `facebook.com`, `www.facebook.com`, `fbcdn.net`, `instagram.com`, `cdninstagram.com`, `whatsapp.com`, `web.whatsapp.com` |
| Other social and chat | `linkedin.com`, `discord.com`, `t.me`, `web.telegram.org`, `viber.com` |
| Google services | `play.google.com`, `news.google.com`, `yt3.ggpht.com`, `*.googlevideo.com` (not the apex) |
| Media | `meduza.io`, `bbc.com`, `dw.com`, `medium.com`, `soundcloud.com` |
| Torrents | `rutracker.org` |
| VPN vendors and tools | `nordvpn.com`, `protonvpn.com`, `proton.me`, `mullvad.net`, `expressvpn.com`, `surfshark.com`, `windscribe.com`, `psiphon.ca`, `amnezia.org`, `getoutline.org`, `torproject.org` |
| Hosting and measurement | `hetzner.com`, `speedtest.net` |

**Passed**

| Group | Names |
|---|---|
| Google | `google.com`, `googleapis.com`, `youtubei.googleapis.com`, `ytimg.com`, `i.ytimg.com`, `googlevideo.com` (apex) |
| YouTube | `youtube.com`, `www.youtube.com` (to 1.1.1.1; see [YouTube](#youtube)) |
| Chat | `discord.gg`, `telegram.org`, `signal.org` |
| AI services | `chatgpt.com`, `openai.com`, `claude.ai`, `anthropic.com` |
| Big platforms | `apple.com`, `icloud.com`, `microsoft.com`, `github.com`, `netflix.com`, `spotify.com`, `zoom.us`, `tiktok.com`, `roblox.com` |
| Other | `wikipedia.org`, `archive.org`, `patreon.com`, `vk.com`, `ok.ru`, `hetzner.de`, `example.com` |

`discord.com` is blocked while `discord.gg` passes; `telegram.org` passes
by name but its addresses are blocked ([addresses.md](addresses.md)). Some
names that pass here are dropped towards foreign hosting by a different
rule ([hosting.md](hosting.md#borrowed-names-on-foreign-hosting)).

## TLS on port 80

On server port 80 every ClientHello was dropped, `example.com` included,
both to Cloudflare and to our own server, whose capture showed nothing
arrive. A hello the box cannot parse passes, and so does ordinary HTTP. A
whole handshake record that is not a ClientHello is dropped too
([classifier.md](classifier.md#broken-handshakes-on-port-80)).

Earlier we read this as "a broken handshake on port 80"; the clean
example.com test showed it is any TLS. In the profile: `tls-on-80`, a
`client-hello` trigger on port 80.

## HTTP Host

The `Host` list is shorter than the SNI list (`twitter.com`, `x.com`,
`instagram.com`, `rutracker.org`, `hetzner.com` were confirmed) and only
applies on server port 80; the same request on 8443, 47801 or 22022
passed.

| Request variant | Result |
|---|---|
| `Host: twitter.com` | dropped |
| `host: twitter.com`, `HOST:twitter.com`, two spaces, a tab | dropped: the header is normalised |
| `Host: twitter.com:80`, `Host: twitter.com.` | dropped |
| `Host: www.twitter.com` | dropped |
| `POST` instead of `GET`; `HTTP/1.0` | dropped |
| `Host` after 1.2 KB of other headers | dropped |
| absolute URI `GET http://twitter.com/` with `Host: example.com` | passes: only `Host` is read |
| two `Host` headers, listed one first or second | passes |
| lowercase method `get / HTTP/1.1` | passes: not recognised as HTTP |
| `CONNECT twitter.com:443` | passes |
| a second request on a keep-alive flow | passes, see [parsing.md](parsing.md#how-deep-it-looks) |

## QUIC

QUIC v1 Initials (one 1200-byte datagram from aioquic) with a listed SNI
were dropped on **every** UDP port we tried: 443, 4433, 47803 and 53530.
Unlike TCP, the QUIC filter is not bound to port 443.

| Initial | `twitter.com` |
|---|---|
| QUIC v1 | dropped, any port |
| QUIC v2 (RFC 9369) | passes |
| draft-29 | dropped (corrected on 17 December, see below) |

The first run on 16 December had draft-29 passing. The [field
probes](../../tools/field/README.md) on 17 December built every Initial by
hand from the specifications (the v1 and v2 ones checked by decrypting them
with aioquic) and sent each three times to our server's UDP echo port:
draft-29 with `twitter.com` was dropped 3 of 3, and so was v1; v2 passed 3
of 3; `example.com` passed in every version. The earlier draft-29 packet
was most likely malformed, so the box could not read it. Cloudflare does
not answer v2 at all, so v2 can only be tested against a server of one's
own.

The box decrypts v1 and draft-29 Initials, not v2. `example.com` and `www.youtube.com`
completed the handshake. In the profile: `quic-sni`, no port limit.

## YouTube

YouTube is not on the SNI list. It is blocked in two other ways:

- `*.googlevideo.com`, where the video comes from, is on the SNI list:
  dropped towards 1.1.1.1 as well. `redirector.googlevideo.com` fails.
- `youtube.com`, `www.youtube.com` and `m.youtube.com` are dropped
  **only towards Google's addresses** (tested on 142.251.152.4). The same
  names pass to 1.1.1.1 and to Hetzner, and `www.google.com` passes on the
  same Google address.

`i.ytimg.com` (thumbnails) works. The page and the video are cut; the
images are not. In the profile: `googlevideo` and `youtube-google`, the
latter scoped to a stand-in address range.

## ECH

| ClientHello to 1.1.1.1:443 | Result |
|---|---|
| ECH extension (`0xfe0d`), outer SNI `cloudflare-ech.com` | dropped |
| no ECH, SNI `cloudflare-ech.com` | passes |
| ECH, outer SNI `example.com` or `crypto.cloudflare.com` | passes |
| ECH with `cloudflare-ech.com` to our French server | passes |
| ECH with `cloudflare-ech.com` to our server on a high port | passes |

So the rule needs all three: the extension, Cloudflare's shared outer
name and a Cloudflare address. It blocks Cloudflare's ECH as browsers use
it, not ECH in general. In the profile: `ech`, the new `ech` trigger with
an `exact` match, scoped to a stand-in range.
