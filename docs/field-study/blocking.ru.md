# Блокировка по имени: SNI, Host, QUIC, YouTube и ECH

*[English version](blocking.md)*

ТСПУ читает имя сервера, которое запрашивает клиент, и обрывает поток,
если имя есть в списке. Списков несколько, и каждый действует в своём
месте. Все они дропают молча: пакет с именем до сервера не доходит, и
после этого не доходит ничего из этого потока
(см. [parsing.ru.md](parsing.ru.md#что-покрывает-блокировка)).

## Где действует список SNI

ClientHello с `twitter.com` и с `example.com` на Cloudflare (1.1.1.1) и на
наш французский сервер, на все порты, которые он слушал:

| Порт сервера | `twitter.com` |
|---|---|
| 443 | дроп |
| 8443, 2053, 2083, 2087, 2096 (другие TLS-порты Cloudflare) | проходит |
| 8080, 8880 | проходит |
| 853 (DoT) | проходит |
| высокие порты (например, 47801, 22022) | проходит |
| 80 | дроп, но `example.com` тоже: см. [TLS на порту 80](#tls-на-порту-80) |

Список SNI привязан к порту сервера 443, а не к адресу и не к «всему, что
похоже на TLS». Сервис на другом порту ему недоступен. Потоки, открытые
снаружи к российскому серверу на 443, по этому списку тоже не
проверялись: hello с `twitter.com`, отправленный из Франции на VPS,
прошёл.

В профиле: `ports = [443]` и `opened_by = "local"` у `sni-block`.

## Как сопоставляются имена

| Отправленный SNI | Результат | Что это показывает |
|---|---|---|
| `twitter.com`, `api.twitter.com`, `a.b.c.twitter.com` | дроп | поддомены любой глубины |
| `TWITTER.COM`, `Twitter.Com` | дроп | регистр не важен |
| `twitter.com.` | дроп | точка в конце отбрасывается |
| `wwwtwitter.com`, `xtwitter.com` | проходит | суффикс только по границе метки |
| `twitter.com.example.org` | проходит | имя должно заканчиваться на имя из списка |
| `twitter.co` | проходит | нечёткого совпадения нет |
| `twitter.com:443` | проходит | имя берётся буквально |
| без SNI | проходит | |

Это стандартное для модели сопоставление `suffix`. Единственное
исключение — `googlevideo.com`: его поддомены дропаются, а сам домен
проходит, поэтому в профиле указан `.googlevideo.com` с
`match = "substring"`.

## Список SNI

Проверяли на 443 в сторону 1.1.1.1 (адрес, которого нет ни в одном
списке), так что решало только имя.

**Дропаются**

| Группа | Имена |
|---|---|
| X / Twitter | `twitter.com`, `x.com`, `t.co`, `twimg.com` |
| Meta | `facebook.com`, `www.facebook.com`, `fbcdn.net`, `instagram.com`, `cdninstagram.com`, `whatsapp.com`, `web.whatsapp.com` |
| Другие соцсети и мессенджеры | `linkedin.com`, `discord.com`, `t.me`, `web.telegram.org`, `viber.com` |
| Сервисы Google | `play.google.com`, `news.google.com`, `yt3.ggpht.com`, `*.googlevideo.com` (не сам домен) |
| СМИ | `meduza.io`, `bbc.com`, `dw.com`, `medium.com`, `soundcloud.com` |
| Торренты | `rutracker.org` |
| VPN-сервисы и инструменты | `nordvpn.com`, `protonvpn.com`, `proton.me`, `mullvad.net`, `expressvpn.com`, `surfshark.com`, `windscribe.com`, `psiphon.ca`, `amnezia.org`, `getoutline.org`, `torproject.org` |
| Хостинг и замеры | `hetzner.com`, `speedtest.net` |

**Проходят**

| Группа | Имена |
|---|---|
| Google | `google.com`, `googleapis.com`, `youtubei.googleapis.com`, `ytimg.com`, `i.ytimg.com`, `googlevideo.com` (сам домен) |
| YouTube | `youtube.com`, `www.youtube.com` (на 1.1.1.1; см. [YouTube](#youtube)) |
| Мессенджеры | `discord.gg`, `telegram.org`, `signal.org` |
| AI-сервисы | `chatgpt.com`, `openai.com`, `claude.ai`, `anthropic.com` |
| Крупные платформы | `apple.com`, `icloud.com`, `microsoft.com`, `github.com`, `netflix.com`, `spotify.com`, `zoom.us`, `tiktok.com`, `roblox.com` |
| Прочее | `wikipedia.org`, `archive.org`, `patreon.com`, `vk.com`, `ok.ru`, `hetzner.de`, `example.com` |

`discord.com` заблокирован, а `discord.gg` проходит; `telegram.org`
проходит по имени, но его адреса заблокированы
([addresses.ru.md](addresses.ru.md)). Часть имён, которые здесь проходят,
дропается в сторону зарубежного хостинга другим правилом
([hosting.ru.md](hosting.ru.md#заимствованные-имена-на-зарубежном-хостинге)).

## TLS на порту 80

На порту сервера 80 дропался любой ClientHello, включая `example.com`, и
на Cloudflare, и на наш сервер, в дампе которого ничего не появилось.
Hello, который ТСПУ не может разобрать, проходит, обычный HTTP тоже.
Целая handshake-запись, которая не является ClientHello, тоже дропается
([classifier.ru.md](classifier.ru.md#сломанные-рукопожатия-на-порту-80)).

Раньше мы считали, что это «битый handshake на порту 80»; чистый тест с
example.com показал, что это любой TLS. В профиле: `tls-on-80`, триггер
`client-hello` на порту 80.

## HTTP Host

Список `Host` короче списка SNI (подтверждены `twitter.com`, `x.com`,
`instagram.com`, `rutracker.org`, `hetzner.com`) и действует только на
порту сервера 80; тот же запрос на 8443, 47801 или 22022 прошёл.

| Вариант запроса | Результат |
|---|---|
| `Host: twitter.com` | дроп |
| `host: twitter.com`, `HOST:twitter.com`, два пробела, табуляция | дроп: заголовок нормализуется |
| `Host: twitter.com:80`, `Host: twitter.com.` | дроп |
| `Host: www.twitter.com` | дроп |
| `POST` вместо `GET`; `HTTP/1.0` | дроп |
| `Host` после 1,2 КБ других заголовков | дроп |
| абсолютный URI `GET http://twitter.com/` с `Host: example.com` | проходит: читается только `Host` |
| два заголовка `Host`, имя из списка первым или вторым | проходит |
| метод в нижнем регистре `get / HTTP/1.1` | проходит: не распознаётся как HTTP |
| `CONNECT twitter.com:443` | проходит |
| второй запрос в keep-alive потоке | проходит, см. [parsing.ru.md](parsing.ru.md#насколько-глубоко-он-смотрит) |

## QUIC

QUIC v1 Initial (одна датаграмма на 1200 байт из aioquic) с SNI из списка
дропались на **любом** UDP-порту, который мы пробовали: 443, 4433, 47803 и
53530. В отличие от TCP, фильтр QUIC к порту 443 не привязан.

| Initial | `twitter.com` |
|---|---|
| QUIC v1 | дроп, любой порт |
| QUIC v2 (RFC 9369) | проходит |
| draft-29 | дроп (исправлено 17 декабря, см. ниже) |

В первом прогоне 16 декабря draft-29 проходил. [Полевые
пробы](../../tools/field/README.ru.md) 17 декабря собирали каждый Initial
вручную по спецификациям (v1 и v2 проверены расшифровкой в aioquic) и
отправляли каждый трижды на UDP echo-порт нашего сервера: draft-29 с
`twitter.com` дропнулся 3 из 3, v1 тоже; v2 прошёл 3 из 3; `example.com`
прошёл во всех версиях. Скорее всего, прежний пакет draft-29 был
сформирован с ошибкой, и ТСПУ не смог его прочитать. Cloudflare на v2
вообще не отвечает, поэтому v2 можно проверить только на своём сервере.

ТСПУ расшифровывает Initial v1 и draft-29, но не v2. `example.com` и
`www.youtube.com` завершили handshake. В профиле: `quic-sni`, без
ограничения по порту.

## YouTube

YouTube нет в списке SNI. Он блокируется двумя другими способами:

- `*.googlevideo.com`, откуда идёт видео, есть в списке SNI: дропается и
  в сторону 1.1.1.1. `redirector.googlevideo.com` не работает.
- `youtube.com`, `www.youtube.com` и `m.youtube.com` дропаются **только в
  сторону адресов Google** (проверяли на 142.251.152.4). Те же имена
  проходят на 1.1.1.1 и на Hetzner, а `www.google.com` проходит на тот же
  адрес Google.

`i.ytimg.com` (превью) работает. Страница и видео режутся, картинки нет.
В профиле: `googlevideo` и `youtube-google`, второе ограничено условным
диапазоном адресов.

## ECH

| ClientHello на 1.1.1.1:443 | Результат |
|---|---|
| расширение ECH (`0xfe0d`), внешний SNI `cloudflare-ech.com` | дроп |
| без ECH, SNI `cloudflare-ech.com` | проходит |
| ECH, внешний SNI `example.com` или `crypto.cloudflare.com` | проходит |
| ECH с `cloudflare-ech.com` на наш французский сервер | проходит |
| ECH с `cloudflare-ech.com` на наш сервер на высоком порту | проходит |

Значит, правилу нужны все три условия: расширение, общее внешнее имя
Cloudflare и адрес Cloudflare. Оно блокирует ECH Cloudflare в том виде, в
каком его используют браузеры, а не ECH вообще. В профиле: `ech`, новый
триггер `ech` с сопоставлением `exact`, ограниченный условным диапазоном.
