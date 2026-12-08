#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
RUST_TOOLCHAIN="${RUST_TOOLCHAIN:-1.94.0}"

command -v rustup >/dev/null || { echo "rustup is missing from the Codespaces Rust image." >&2; exit 1; }
command -v cargo >/dev/null || { echo "cargo is missing from the Codespaces Rust image." >&2; exit 1; }
command -v node >/dev/null || { echo "Node.js is missing from the Codespaces feature setup." >&2; exit 1; }
command -v python3 >/dev/null || { echo "Python 3 is missing from the Codespaces feature setup." >&2; exit 1; }
command -v docker >/dev/null || { echo "Docker CLI is missing; enable the Docker-in-Docker feature." >&2; exit 1; }

if ! rustup toolchain list | grep -Fq "${RUST_TOOLCHAIN}-"; then
  rustup toolchain install "$RUST_TOOLCHAIN" --profile minimal --component rustfmt --component clippy
fi
rustup target add --toolchain "$RUST_TOOLCHAIN" wasm32-unknown-unknown

# Serein's Cargo dependencies include native build steps (AWS-LC); install only
# system build tools, not additional application/runtime Rust dependencies.
if command -v apt-get >/dev/null && command -v sudo >/dev/null; then
  sudo apt-get update
  sudo apt-get install -y --no-install-recommends build-essential cmake perl pkg-config
  sudo rm -rf /var/lib/apt/lists/*
fi

cargo "+$RUST_TOOLCHAIN" fetch --locked
cargo "+$RUST_TOOLCHAIN" build --manifest-path crates/serein-core/Cargo.toml \
  --release --target wasm32-unknown-unknown
install -D -m 0644 \
  "target/wasm32-unknown-unknown/release/serein_core.wasm" \
  frontend/web/serein_core.wasm

printf '\nCodespaces setup complete. Rust %s, wasm32 core, Node %s, Python %s.\n' \
  "$RUST_TOOLCHAIN" "$(node --version)" "$(python3 --version)"
printf 'Start PostgreSQL + the bundled Web/API with: ./start.sh\n'
