#!/usr/bin/env bash
# Rebuilds the Rust -> WebAssembly bridge into web/src/wasm/pkg and removes
# wasm-pack's default `.gitignore` (which contains `*`) so the .wasm binary stays committed.
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v wasm-pack >/dev/null 2>&1; then
  echo "error: wasm-pack not found. Install via https://rustwasm.github.io/wasm-pack/installer/ or cargo install wasm-pack." >&2
  exit 1
fi

(cd crates/wasm && wasm-pack build --release --target web --out-dir ../../web/src/wasm/pkg)
rm -f web/src/wasm/pkg/.gitignore
echo "Built web/src/wasm/pkg (removed pkg/.gitignore so binary WASM is trackable by git)."
ls -lh web/src/wasm/pkg/zythera_wasm_bg.wasm
