<div align="center">

<img src="docs/assets/banner.svg" alt="TSPUsim" width="100%">

[English](README.md) · **Русский**

[![CI](https://img.shields.io/github/actions/workflow/status/Rxflex/TSPUsim/ci.yml?branch=main&label=CI)](https://github.com/Rxflex/TSPUsim/actions)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange)](https://www.rust-lang.org/)

TSPUsim — открытая исследовательская модель ТСПУ, систем глубокой
инспекции трафика, которые обязаны ставить российские провайдеры. Она
прогоняет дампы трафика или встаёт в разрыв живого трафика и для каждого
пакета показывает, что видит устройство, какое правило срабатывает и что
происходит дальше: подмена ответа на RST, дропы, замедление, заморозка
после 16 КБ или режим белых списков. Каждое поведение взято из
опубликованных измерений или наблюдений сообщества, поэтому исследователи,
разработчики средств обхода и просто любопытные могут разобраться, почему
что-то блокируется, и проверить способ обхода без российского подключения.

**[Попробовать в браузере →](https://rxflex.github.io/TSPUsim/)**

</div>

## Оглавление

- [Возможности](#возможности)
- [Быстрый старт](#быстрый-старт)
- [Использование](#использование)
- [Конфигурация](#конфигурация)
- [Структура проекта](#структура-проекта)
- [Документация](#документация)
- [Как внести вклад](#как-внести-вклад)
- [Лицензия](#лицензия)

## Возможности

- **Песочница в браузере:** соберите ClientHello по TCP или QUIC либо
  загрузите дамп и посмотрите решение по каждому пакету на
  <https://rxflex.github.io/TSPUsim/>. Модель работает как WebAssembly,
  ничего не отправляется на сервер.
- **Поведение с источниками:** SNI-I…IV, блокировка QUIC v1 и QUIC по SNI
  (с расшифровкой Initial), блокировка по
  IP и измеренные таймауты из статей IMC 2021/2022, а также заморозка, баны
  по /32 и белые списки 2024–2026 годов из наблюдений сообщества; у каждого
  правила указан источник.
- **Объяснения, а не только вердикты:** хронология того, что разобрал DPI,
  почему он сдался или сработал и что стало с каждым пакетом.
- **Дампы на входе и на выходе:** прогон pcap и pcapng и запись трафика в
  том виде, в каком он вышел бы из устройства, для сравнения в Wireshark.
- **Живой стенд:** три сетевых неймспейса и NFQUEUE ставят модель перед
  настоящими curl, браузерами и прокси-клиентами на любой Linux-машине.
- **Проверка обходов:** `lab/probe.py` меняет форму настоящего ClientHello
  (дробление по TCP-сегментам, по TLS-записям, мусор в начале, фейковые
  ClientHello как в zapret) и показывает, какую слабость DPI использует
  каждый приём.
- **Коробка, а не только её DPI:** очереди IPv4-фрагментов с пределом в 45
  фрагментов и подменой TTL, пропускная способность с fail-open или
  fail-closed при перегрузке, центральный список исключений, коробки,
  которые видят только одно направление асимметричного пути, и линк,
  уходящий в байпас или деградирующий по команде;
  `lab/detect.py` находит ТСПУ-подобную коробку на пути по обработке
  фрагментов.
- **Отпечатки:** JA3 и JA4 каждого ClientHello в TCP и QUIC, в хронологии и
  как триггер правила.
- **Вероятность и область действия:** правило может срабатывать на доле
  соединений, держаться за пару адресов часами или касаться только одного
  порта и транспорта.
- **Часы и регионы:** правила включаются и выключаются по местному времени
  коробки, а профили операторов и регионов наследуют общую базу.
- **Шейпинг аплоада:** правило может срабатывать на скорости, которая
  держится минутами, и ограничивать только одно направление.
- **Публичный стенд:** сервер WireGuard пропускает через модель трафик
  других людей; каждый видит свои соединения на живой веб-странице.
- **ТСПУ 2026 года:** одна модель коробки по отчётам конца 2026 года, для
  домашнего и мобильного интернета: отпечатки клиентов, рукопожатия VPN,
  полностью шифрованный трафик, заморозка при параллельных рукопожатиях,
  баны серверов с расширением до /24, белые списки с перечнем разрешённых SNI.
- **Редактируемые профили:** устройства описаны в TOML; в комплекте
  пятнадцать, от замедлителя 2021 года до мобильных белых списков и перегруженных
  узлов 2026-го.

## Быстрый старт

Нужно: Rust 1.88 или новее. Для стенда — Linux и root.

```bash
git clone https://github.com/Rxflex/TSPUsim.git
cd TSPUsim
cargo build --release
target/release/tspusim analyze examples/lab-sample.pcap
```

Вывод заканчивается таблицей потоков:

```
Flows
  TCP 100.64.0.2:43350 → 198.51.100.7:443
    TLS SNI twitter.com · rule sni-i · passed 9 dropped 0 rewritten 5 · local→ 717 B, ←remote 0 B
  UDP 100.64.0.2:58166 → 198.51.100.7:443
    QUIC v1 · rule quic-v1 · passed 0 dropped 1 rewritten 0 · local→ 0 B, ←remote 0 B
```

## Использование

```bash
# Прогнать дамп через профиль: текстом или строками JSON
target/release/tspusim analyze capture.pcapng -p profiles/community-2026.toml
target/release/tspusim analyze capture.pcapng --format json --after after.pcap

# Описать профиль простыми словами
target/release/tspusim profile profiles/tspu-2022.toml

# Живой стенд: абонент → ТСПУ → «интернет»
sudo lab/lab.sh up
sudo lab/lab.sh run profiles/tspu-2022.toml
sudo lab/lab.sh client curl -k --resolve twitter.com:443:198.51.100.7 https://twitter.com/
sudo lab/lab.sh client python3 lab/probe.py 198.51.100.7 twitter.com --split 40
sudo lab/lab.sh client python3 lab/detect.py 198.51.100.7
sudo lab/lab.sh down
```

Руководство по стенду с результатами каждой проверки — в [docs/lab.md](docs/lab.md).

### Публичный стенд

```bash
sudo stand/stand.sh up --wan eth0 --endpoint stand.example.org
sudo stand/stand.sh add alice > alice.conf     # конфиг WireGuard для участника
sudo stand/stand.sh run profiles/community-2026.toml
```

Участники ходят в интернет через туннель и открывают
`http://100.64.1.1:8080/`, где видно, что коробка сделала с их соединениями.
Подробности — в [docs/stand.md](docs/stand.md).

<p align="center"><img src="docs/assets/stand.png" alt="Веб-страница стенда" width="720"></p>

## Конфигурация

Поведение задаётся профилями, а не переменными окружения:

| Профиль | Что моделирует |
|---|---|
| `profiles/tspu-2026-fixed.toml` | ТСПУ конца 2026 года на домашнем интернете: SNI, SNI в QUIC, ECH, отпечатки с баном сервера, рукопожатия VPN, полностью шифрованный трафик, всплески рукопожатий, заморозка 16 КБ, ограничение тяжёлых туннелей, шейпинг аплоада |
| `profiles/tspu-2026-mobile.toml` | то же ядро на мобильном интернете: белые списки с перечнем разрешённых SNI, обрыв ClientHello на TCP/443, блокировка UDP |
| `profiles/tspu-2022.toml` | IMC 2022: SNI-I/II/IV, QUIC v1, блокировка по IP, измеренные таймауты |
| `profiles/throttle-2021.toml` | IMC 2021: замедление Twitter с нестрогим сравнением доменов |
| `profiles/community-2026.toml` | заморозка 16 КБ к хостингам, баны по /32, блокировка по SNI в TCP и QUIC с пересборкой |
| `profiles/hello-cut-2026.toml` | любой ClientHello на TCP/443 режется в 30% соединений; UDP/443 закрыт |
| `profiles/fingerprint-2026.toml` | дроп после ClientHello с отпечатком JA4 из списка, при любом SNI |
| `profiles/quic-sni-2023.toml` | SNI из расшифрованных QUIC Initial; QUIC v2 проходит |
| `profiles/whitelist-mobile.toml` | мобильные белые списки с DPI внутри разрешённых сетей |
| `profiles/asymmetric-2022.toml` | коробка видит только исходящий трафик и блокирует серверы абонентов |
| `profiles/faulty-link.toml` | линк уходит в байпас, возвращается, потом тихо теряет трафик |
| `profiles/upload-shaping-2026.toml` | аплоад выше 300 Мбит/с дольше 10 минут режется до 200 Мбит/с |
| `profiles/mobile-siberia-2026.toml` | мобильный белый список с 11:00 до 01:00 по UTC+7 на общей базе |
| `profiles/daytime-throttle-2025.toml` | зарубежные хостинги днём режутся до 500 кбит/с |
| `profiles/overload-2026.toml` | узел, который при перегрузке пропускает всё (сообщения прессы, не подтверждено) |

Формат (триггеры, действия, таймауты) описан в
[docs/configuration.md](docs/configuration.md). `RUST_LOG` задаёт уровень
собственных логов программы.

## Структура проекта

```
crates/
├── tspu-core/      # модель: device, fragment, packet, conntrack, inspect, policy, enforce, engine, trace
├── tspu-web/       # модель для браузера (wasm-bindgen)
└── tspusim/        # CLI: прогон дампов, режим NFQUEUE, отчёты
profiles/           # профили устройств (TOML)
lab/                # стенд на неймспейсах, тестовый сервер, проверки обходов и обнаружения
stand/              # публичный стенд: сервер WireGuard вокруг модели
web/                # песочница в браузере (статическая страница, модель в WebAssembly)
examples/           # пример дампа со стенда
docs/               # архитектура, профили, стенд, исследования, ADR
```

## Документация

- [Начало работы](docs/getting-started.md)
- [Стенд](docs/lab.md)
- [Публичный стенд](docs/stand.md)
- [Песочница](docs/playground.md)
- [Профили](docs/configuration.md)
- [Архитектура](docs/architecture.md)
- [ТСПУ в конце 2026 года](docs/research/tspu-2026.md)
- [ТСПУ как устройство](docs/research/tspu-device.md)
- [Опубликованные измерения](docs/research/papers.md)
- [Наблюдения сообщества и способы обхода](docs/research/community-reports.md)
- [Дорожная карта](docs/roadmap.md)
- [Решения (ADR)](docs/adr/)
- [Список изменений](CHANGELOG.md)

Страницы в `docs/` написаны на английском; оглавление есть и
[на русском](docs/README.ru.md).

## Как внести вклад

Наблюдения из реальных сетей ценны не меньше кода: заведите issue по
шаблону *Behaviour report*. Ветки называются по Conventional Branch
(`feature/quic-sni`), коммиты — по Conventional Commits
(`feat(inspect): read the SNI from QUIC initials`). Перед pull request:

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Подробности — в [CONTRIBUTING.md](CONTRIBUTING.md). TSPUsim создан, чтобы
система цензуры стала понятной; не используйте его, чтобы строить или
настраивать такую систему.

## Лицензия

[GPL-3.0-or-later](LICENSE).
