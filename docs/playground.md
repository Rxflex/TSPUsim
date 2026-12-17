# The playground

**Open it:** <https://rxflex.github.io/TSPUsim/>

The site has four parts, in English and Russian (the switch in the top bar
keeps the page you are on):

| Route | What it shows |
|---|---|
| `#/en`, `#/ru` | a summary of the findings, each linking to its section |
| `#/en/playground` | the playground |
| `#/en/research`, `#/en/research/<chapter>` | the [field study](field-study/README.md), rendered from `docs/field-study/*.md` |
| `#/en/probes` | the [probe kit](../tools/field/README.md), from `tools/field/README.md` |

The first visit picks the language from the browser and remembers the
choice. Russian pages come from the `*.ru.md` files next to the English
ones; an anchor written for the English page still finds the matching
heading on the Russian one.

The playground is the model compiled to WebAssembly, running in the page.
Pick a scenario or type a name, and the page shows the path from the
subscriber through the box to the server, the verdict in one line, every
packet as a coloured cell and a timeline that explains each decision.
Nothing leaves the page.

![The playground](assets/playground.png)

## What you can do

- **Pick and edit a profile.** Every shipped profile is built in, bases for
  `extends` included. Edits apply to the next run; *Reset* restores the
  shipped text.
- **Set the local time** (`10:59`, `sat 23:58`) for profiles with rule
  hours. Empty means now.
- **Craft an exchange.** A TCP handshake or QUIC v1 Initials carrying a
  ClientHello, followed by data from the server and, optionally, the client.

  | Field | Effect |
  |---|---|
  | Server name | SNI of the hello |
  | Transport | TLS over TCP, or QUIC v1 (the Initial is encrypted as a client's is) |
  | Server address, port | where the flow goes; address rules match on these |
  | Split hello after | cut the TLS record into two TCP segments |
  | Second half first | send the second segment of a split hello before the first |
  | Split into TLS records after | cut the handshake message into two TLS records |
  | Offer ECH | add an `encrypted_client_hello` extension; the SNI is the outer name |
  | Decoy hello SNI | send a hello with this name first, as fake-hello tools do |
  | Server sends, client sends | bytes after the handshake, for freezes, throttling and upload shaping |
  | Post-quantum key share | add a 1216-byte X25519MLKEM768 share: the hello spans two segments or two Initials |

  Scenarios set up the measured cases and say what to expect. On
  `datacenter-2026`: Reality with a listed target (`www.microsoft.com`,
  dropped), with a spared one (`www.samsung.com`, passes), SelfSteal with
  the server's own name (frozen after 25 packets), a QUIC tunnel with a
  spared name, a split hello the box joins, the halves out of order, a hello
  in two TLS records and Cloudflare's ECH. On older profiles: the 2022
  blocked SNI and split hello, QUIC with a decoy, and the 2026 mobile
  bridge.
- **Replay a capture.** pcap or pcapng, with Ethernet, Linux cooked or raw IP
  frames, up to 64 MB. *Use the lab sample capture* loads
  `examples/lab-sample.pcap`. Subscriber addresses must be inside the
  profile's `[network] local`; edit the profile if yours are not.

The crafted client is 100.64.0.2. The default server, 198.51.100.7, is the
lab's: profiles that name hosting ranges treat it as foreign hosting.

## Build and run locally

Needs the `wasm32-unknown-unknown` target, clang (for `ring`),
`wasm-bindgen-cli` at the version in `Cargo.lock` and Node.js 20 or newer.

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
web/build.sh
npm --prefix web run preview
```

For work on the page, `npm --prefix web run dev` serves it with reload once
`web/build.sh` has put the model in `web/public/pkg/`.

## How it is built

- `crates/tspu-web` wraps `tspu-core` with three `wasm-bindgen` functions:
  `profiles()`, `analyze(path, text, bytes, clock)` and
  `craft(path, text, exchange, clock, now)`. Each returns the run as JSON:
  profile, local time, events, packets with verdicts and flow summaries.
- The capture reader, `Replay` and the traffic builder (`tspu_core::craft`)
  live in the core, so the CLI, the tests and the page share them.
- The page (`web/`) is React and TypeScript, built with Vite and Tailwind
  CSS. React Router serves the pages from the URL hash, so GitHub Pages
  needs no rewrites. The study is bundled from the repository's Markdown at
  build time and rendered with `react-markdown` (GFM tables, GitHub heading
  ids); links between study pages stay on the site, others go to GitHub.
  Interface strings live in `web/src/i18n/en.ts` and `ru.ts`. Text is set
  in Geist, code and data in JetBrains Mono. shadcn/ui primitives, Magic UI effects (terminal, hyper text,
  number ticker, flickering grid, magic card, animated beam)
  and the `darkmatter` tweakcn theme. Third-party code and its licences
  are listed in `web/THIRD_PARTY.md`.
- `.github/workflows/pages.yml` builds it and publishes it to GitHub Pages
  on every push to `main`.

## Limits

- One run at a time on the page's thread; captures of tens of megabytes
  take a few seconds.
- The packet cells show the first 240 packets and the table the first
  2000. The timeline shows every event.
- Crafted traffic is one flow. For several flows at once, replay a capture.
