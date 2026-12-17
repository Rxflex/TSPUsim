# The playground

**Open it:** <https://rxflex.github.io/TSPUsim/>

The playground is the model compiled to WebAssembly, running in a static
page. Pick a profile, craft an exchange or drop in a capture, and see every
packet with the box's verdict and a timeline that explains each decision.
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

  Presets set up the common cases: a blocked SNI, a split post-quantum
  hello that a 2022 box misses, QUIC with a decoy that decides the flow,
  the 16 KB freeze to hosting, and two 2026 mobile requests to a Russian
  address: with an allowed server name (a bridge) it passes, with another
  it freezes. A second row replays the [field study](field-study/README.md)
  on `datacenter-2026`: a split hello the box joins, the same halves out of
  order and a hello in two TLS records (both pass), a borrowed
  `www.microsoft.com` towards foreign hosting, and Cloudflare's ECH.
- **Replay a capture.** pcap or pcapng, with Ethernet, Linux cooked or raw IP
  frames, up to 64 MB. *Use the lab sample capture* loads
  `examples/lab-sample.pcap`. Subscriber addresses must be inside the
  profile's `[network] local`; edit the profile if yours are not.

The crafted client is 100.64.0.2. The default server, 198.51.100.7, is the
lab's: profiles that name hosting ranges treat it as foreign hosting.

## Build and run locally

Needs the `wasm32-unknown-unknown` target, clang (for `ring`) and
`wasm-bindgen-cli` at the version in `Cargo.lock`.

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked
web/build.sh
python3 -m http.server -d web 8000
```

The page loads Basecoat and the Geist fonts from CDNs.

## How it is built

- `crates/tspu-web` wraps `tspu-core` with three `wasm-bindgen` functions:
  `profiles()`, `analyze(path, text, bytes, clock)` and
  `craft(path, text, exchange, clock, now)`. Each returns the run as JSON:
  profile, local time, events, packets with verdicts and flow summaries.
- The capture reader, `Replay` and the traffic builder (`tspu_core::craft`)
  live in the core, so the CLI, the tests and the page share them.
- The page is plain HTML and JavaScript (`web/`) on Basecoat components
  with the `vercel` tweakcn theme.
- `.github/workflows/pages.yml` builds it and publishes it to GitHub Pages
  on every push to `main`.

## Limits

- One run at a time on the page's thread; captures of tens of megabytes
  take a few seconds.
- The table shows the first 2000 packets. The timeline shows every event.
- Crafted traffic is one flow. For several flows at once, replay a capture.
