#!/usr/bin/env bash
# Builds the site into web/dist/: the model as WebAssembly in
# web/public/pkg/ with the lab sample capture, then the React app.
# Needs the wasm32 target, clang (for ring), wasm-bindgen-cli matching the
# wasm-bindgen crate version, and Node.js 20 or newer.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
cargo build -p tspu-web --release --target wasm32-unknown-unknown --locked
wasm-bindgen --target web --no-typescript --out-dir web/public/pkg \
  target/wasm32-unknown-unknown/release/tspu_web.wasm
cp examples/lab-sample.pcap web/public/pkg/
cd web
npm ci --no-audit --no-fund
npm run build
echo "built web/dist/; preview it with: npm --prefix web run preview"
