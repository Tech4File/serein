#!/usr/bin/env bash
set -euo pipefail

BACKEND_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$BACKEND_DIR/.." && pwd)"
cd "$ROOT"

if [[ -f "$ROOT/.env" ]]; then
  set -a
  # Shell-compatible environment only; never commit credentials in .env.
  # shellcheck disable=SC1091
  source "$ROOT/.env"
  set +a
fi

if [[ -z "${DATABASE_URL:-}" ]]; then
  echo "DATABASE_URL is required. Configure an authorized PostgreSQL database before starting the API." >&2
  exit 2
fi

command -v cargo >/dev/null || { echo "Cargo is required to build/run the Serein API." >&2; exit 1; }
command -v python3 >/dev/null || { echo "Python 3 is required to validate the database URL before startup." >&2; exit 1; }

python3 - "$DATABASE_URL" <<'PY'
import sys
from urllib.parse import urlsplit
try:
    parsed = urlsplit(sys.argv[1])
    if parsed.scheme not in {'postgres', 'postgresql'} or not parsed.hostname:
        raise ValueError('DATABASE_URL must be a postgres:// URL with a host')
except ValueError as error:
    print(error, file=sys.stderr)
    raise SystemExit(2)
PY

export LISTEN_ADDR="${LISTEN_ADDR:-0.0.0.0:8080}"
export COOKIE_SECURE="${COOKIE_SECURE:-true}"
# Native clients do not send browser Origin headers. For a separately hosted
# browser client, provide its exact HTTPS origin(s), comma-separated.
export ALLOWED_WEB_ORIGINS="${ALLOWED_WEB_ORIGINS:-https://localhost}"
export SEREIN_WEB_ROOT="${SEREIN_WEB_ROOT:-$ROOT/frontend/web}"

printf 'Starting Serein API only on %s. No Web, Android, or iOS client is started.\n' "$LISTEN_ADDR"
printf 'Database startup may apply schema DDL/backfills and background cleanup; use only an authorized isolated database.\n'
printf 'Build context: workspace root (backend uses shared local Rust crates).\n'
exec cargo "+${RUST_TOOLCHAIN:-1.94.0}" run --manifest-path "$BACKEND_DIR/Cargo.toml" -p serein-api --bin serein-api
