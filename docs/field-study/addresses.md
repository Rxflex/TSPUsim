# Address blocks and DNS

*[Русская версия](addresses.ru.md)*

## Telegram

| Address | TCP 80, 443, 5222 from Russia | ping | from France |
|---|---|---|---|
| 149.154.167.50 | SYN times out | answers | open |
| 149.154.167.91 | SYN times out | answers | open |
| 149.154.175.50 | SYN times out | answers | open |
| 91.108.4.1 | SYN times out | answers | open |
| 91.108.56.130 | SYN times out | answers | open |
| 95.161.76.100 | SYN times out | answers | open |

Telegram's data centres are blocked by address for TCP while ICMP still
passes. `telegram.org` itself sits in those ranges and times out, although
its name is not on the SNI list. In the profile: `telegram`,
`block-address` with `allow_icmp = true`.

## Other addresses that are not blocked

| Address | Result |
|---|---|
| Facebook (157.240.205.35) | TCP connects; only the name is blocked |
| LinkedIn (130.211.32.14) | TCP connects; only the name is blocked |
| Tor directory authorities | TCP connects (one was dead from France too) |

Meta and LinkedIn are blocked by name only ([blocking.md](blocking.md)).

## DNS

| Test | Result |
|---|---|
| `twitter.com`, `rutracker.org`, `facebook.com`, `linkedin.com`, `meduza.io` via 8.8.8.8 and 9.9.9.9 | real answers |
| the same over TCP/53 | real answers |
| the system resolver of the datacenter | real answers |
| DNS queries to addresses with no DNS server | no answer: nothing injects replies |
| DoT to 1.1.1.1:853 | works |
| DoH to `cloudflare-dns.com` and `dns.google` | works |

On this line DNS is untouched: no forged answers, no blocking of
encrypted DNS. All blocking happens on the connection that follows.
