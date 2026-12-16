# 0006. The playground runs the model as WebAssembly

- Status: accepted
- Date: 2026-12-16

## Context

The playground should let anyone send a crafted hello or a capture through
the model without installing anything. A server-side API would need
hosting, would see people's captures, and could fall behind the library.

## Decision

- Compile `tspu-core` to `wasm32-unknown-unknown` and run it in the page.
  A thin crate, `tspu-web`, exposes three functions through `wasm-bindgen`
  and returns JSON. `ring` builds for this target with clang. Its
  `getrandom` dependency uses the browser's crypto through the `js` feature.
- Move what the CLI and the page share into the core: capture reading from
  bytes, `Replay` (sweeps and held packets), the traffic builder, and
  `Policy::load_with` for profiles served from memory.
- Plain HTML and JavaScript, no bundler: Basecoat components from a CDN,
  the tweakcn `vercel` theme, and the `wasm-bindgen --target web` module.
- Publish with GitHub Pages from Actions.

## Consequences

- Captures never leave the browser; the page is static and costs nothing
  to host.
- The module is about 1.2 MB and is fetched once.
- The page needs a CDN for styles and fonts; the model itself does not.
