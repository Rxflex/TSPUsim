#!/usr/bin/env bash
# Builds the playground into web/: the model as WebAssembly in web/pkg/,
# plus the lab sample capture. Needs the wasm32 target, clang (for ring)
# and wasm-bindgen-cli matching the wasm-bindgen crate version.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
cargo build -p tspu-web --release --target wasm32-unknown-unknown --locked
wasm-bindgen --target web --no-typescript --out-dir web/pkg \
  target/wasm32-unknown-unknown/release/tspu_web.wasm
cp examples/lab-sample.pcap web/pkg/
echo "built web/; serve it with: python3 -m http.server -d web 8000"
