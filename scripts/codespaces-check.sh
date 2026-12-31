#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
RUST_TOOLCHAIN="${RUST_TOOLCHAIN:-1.94.0}"
# Resolve Cargo's optional target directory relative to the repository (the
# working directory above), rather than copying a stale default-target WASM.
CARGO_OUTPUT="${CARGO_TARGET_DIR:-$ROOT/target}"
[[ "$CARGO_OUTPUT" = /* ]] || CARGO_OUTPUT="$ROOT/$CARGO_OUTPUT"

printf '\n== Rust workspace tests (%s) ==\n' "$RUST_TOOLCHAIN"
cargo "+$RUST_TOOLCHAIN" test --workspace --locked

printf '\n== Build WebAssembly core used by browser tests ==\n'
if ! rustup target list --installed --toolchain "$RUST_TOOLCHAIN" | grep -Fxq wasm32-unknown-unknown; then
  rustup target add --toolchain "$RUST_TOOLCHAIN" wasm32-unknown-unknown
fi
cargo "+$RUST_TOOLCHAIN" build --manifest-path crates/serein-core/Cargo.toml \
  --locked --release --target wasm32-unknown-unknown
install -D -m 0644 "$CARGO_OUTPUT/wasm32-unknown-unknown/release/serein_core.wasm" \
  frontend/web/serein_core.wasm

printf '\n== Web tests ==\n'
node --test frontend/web/tests/*.test.cjs

printf '\n== Python tooling tests ==\n'
python3 scripts/check_swift_structure.py
python3 -m unittest discover -s scripts/tests -p 'test_*.py'

printf '\n== Version metadata ==\n'
python3 scripts/check_versions.py

printf '\n== Shell syntax and whitespace ==\n'
bash -n start.sh backend/start.sh .devcontainer/codespaces-setup.sh scripts/codespaces-check.sh \
  backend/tests/api-smoke.sh
node --check scripts/codespaces-web-server.mjs
git diff --check HEAD

printf '\n== Locked release API build ==\n'
cargo "+$RUST_TOOLCHAIN" build --release --locked -p serein-api

printf '\nAll configured Codespaces source gates passed. This does not run iOS/Xcode, Android-device, email-provider, live-call/UDP, or hosted GitHub Actions checks.\n'
