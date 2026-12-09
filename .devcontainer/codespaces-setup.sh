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

git config core.filemode false 2>/dev/null || true
chmod +x start.sh backend/start.sh backend/tests/api-smoke.sh .devcontainer/codespaces-setup.sh scripts/*.sh 2>/dev/null || true

# pipx 1.19.3 rejects the Python feature's group-writable shared environment.
PIPX_VERSION=1.19.2
PIPX_HOME="$HOME/.local/share/pipx"
PIPX_BIN_DIR="$HOME/.local/bin"
PIPX_BIN="$PIPX_BIN_DIR/pipx"
export PIPX_HOME PIPX_BIN_DIR
export PATH="$PIPX_BIN_DIR:$PATH"
mkdir -p "$PIPX_HOME" "$PIPX_BIN_DIR"
if [[ ! -x "$PIPX_BIN" ]] || [[ "$("$PIPX_BIN" --version)" != "$PIPX_VERSION" ]]; then
  python3 -m pip install --user --upgrade "pipx==$PIPX_VERSION"
fi
for tool in flake8 autopep8 black yapf mypy pydocstyle pycodestyle bandit pipenv virtualenv pytest pylint; do
  if ! command -v "$tool" >/dev/null; then
    "$PIPX_BIN" install "$tool"
  fi
done

if ! rustup toolchain list | grep -Fq "${RUST_TOOLCHAIN}-"; then
  rustup toolchain install "$RUST_TOOLCHAIN" --profile minimal --component rustfmt --component clippy
fi
rustup target add --toolchain "$RUST_TOOLCHAIN" wasm32-unknown-unknown

# Serein's Cargo dependencies include native build steps (AWS-LC) and the Android pure-Java
# syntax gate uses javac; install only system build tools, not additional Rust dependencies.
if command -v apt-get >/dev/null && command -v sudo >/dev/null; then
  sudo apt-get update
  sudo apt-get install -y --no-install-recommends build-essential cmake perl pkg-config default-jdk-headless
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
