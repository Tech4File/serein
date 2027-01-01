#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
RUST_TOOLCHAIN="${RUST_TOOLCHAIN:-1.94.0}"

if [[ -f .env ]]; then
  set -a
  # Keep .env shell-compatible; never commit credentials in it.
  # shellcheck disable=SC1091
  source .env
  set +a
fi

# A fresh local Codespaces PostgreSQL volume is the safe default. Normal API
# startup performs schema DDL/backfills and starts periodic cleanup jobs.
DATABASE_WAS_EXPLICIT=false
if [[ -n "${DATABASE_URL:-}" ]]; then DATABASE_WAS_EXPLICIT=true; fi
DATABASE_URL="${DATABASE_URL:-postgres://serein:dev-only-change-me@127.0.0.1:5432/serein}"
export DATABASE_URL
LOCAL_DATABASE=true

if [[ "$DATABASE_WAS_EXPLICIT" == true ]]; then
  database_host="$(python3 - "$DATABASE_URL" <<'PY'
import sys
from urllib.parse import urlsplit
try:
    parsed = urlsplit(sys.argv[1])
    if parsed.scheme not in {'postgres', 'postgresql'} or not parsed.hostname:
        raise ValueError('DATABASE_URL must be a postgres:// URL with a host')
    print(parsed.hostname)
except ValueError as error:
    print(error, file=sys.stderr)
    raise SystemExit(2)
PY
  )"
  case "$database_host" in
    localhost|127.0.0.1|::1) ;;
    *)
      if [[ "${SEREIN_ALLOW_EXTERNAL_DEV_DATABASE:-0}" != "1" ]]; then
        echo "Refusing external DATABASE_URL host '$database_host'." >&2
        echo "The API startup runs schema DDL/backfills and periodic cleanup DELETEs." >&2
        echo "Use an isolated Codespaces database, or explicitly set SEREIN_ALLOW_EXTERNAL_DEV_DATABASE=1 for a disposable test DB." >&2
        exit 2
      fi
      echo "WARNING: external development database explicitly allowed ($database_host). Startup schema initialization and cleanup jobs may mutate it." >&2
      LOCAL_DATABASE=false
      ;;
  esac
fi

if [[ "$LOCAL_DATABASE" == true ]]; then
  command -v docker >/dev/null || { echo "Docker is required for the local PostgreSQL service; reopen in the configured Serein Codespace." >&2; exit 1; }
fi
command -v cargo >/dev/null || { echo "Rust/Cargo is required; run .devcontainer/codespaces-setup.sh." >&2; exit 1; }
command -v node >/dev/null || { echo "Node.js is required for the separate Web development server." >&2; exit 1; }
command -v python3 >/dev/null || { echo "Python 3 is required for safe DB URL/origin handling." >&2; exit 1; }

# Reuse the repository's PostgreSQL service and named volume for local DBs.
# This does not drop, recreate, or clear the DB when the app stops/restarts.
if [[ "$LOCAL_DATABASE" == true ]]; then
  docker compose up -d postgres
  ready=false
  for attempt in $(seq 1 60); do
    if docker compose exec -T postgres pg_isready -U serein -d serein >/dev/null 2>&1; then
      ready=true
      break
    fi
    sleep 2
  done
  if [[ "$ready" != true ]]; then
    echo "PostgreSQL did not become ready; inspect: docker compose logs postgres" >&2
    exit 1
  fi
fi

export SEREIN_WEB_PORT="${SEREIN_WEB_PORT:-5173}"
export SEREIN_WEB_LISTEN_HOST="${SEREIN_WEB_LISTEN_HOST:-0.0.0.0}"
if [[ -n "${CODESPACE_NAME:-}" ]]; then
  export LISTEN_ADDR="${SEREIN_CODESPACES_LISTEN_ADDR:-0.0.0.0:5000}"
  export COOKIE_SECURE="${SEREIN_CODESPACES_COOKIE_SECURE:-true}"
else
  export LISTEN_ADDR="${LISTEN_ADDR:-0.0.0.0:5000}"
  export COOKIE_SECURE="${COOKIE_SECURE:-false}"
fi
API_PORT="${LISTEN_ADDR##*:}"
export SEREIN_API_PORT="$API_PORT"
origins="http://localhost:${SEREIN_WEB_PORT},http://127.0.0.1:${SEREIN_WEB_PORT}"
if [[ -n "${CODESPACE_NAME:-}" && -n "${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN:-}" ]]; then
  web_origin="${SEREIN_CODESPACES_WEB_ORIGIN:-https://${CODESPACE_NAME}-${SEREIN_WEB_PORT}.${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN}}"
  origins="${web_origin},${origins}"
elif [[ -n "${CODESPACE_NAME:-}" ]]; then
  echo "WARNING: forwarded web origin cannot be derived. Set ALLOWED_WEB_ORIGINS to the exact HTTPS web origin." >&2
fi
if [[ -n "${ALLOWED_WEB_ORIGINS:-}" ]]; then origins="${origins},${ALLOWED_WEB_ORIGINS}"; fi
export ALLOWED_WEB_ORIGINS="$origins"
# Empty API base means the page's own origin, served by the fixed loopback proxy.
export SEREIN_DEV_API_BASE="${SEREIN_DEV_API_BASE:-}"
# Explicitly use an API-only asset root. /status and /healthz are API routes.
API_ASSETS="$HOME/.local/share/serein-dev/api-only"
mkdir -p "$API_ASSETS"
printf '%s\n' '<!doctype html><title>Serein API</title><h1>Serein API service</h1><p>Open the Web port for the client. <a href="/status">API status</a> · <a href="/healthz">Health JSON</a></p>' > "$API_ASSETS/index.html"
export SEREIN_WEB_ROOT="$API_ASSETS"

# Do not accidentally accept a stale process as our own healthy API or Web server.
python3 - "$API_PORT" "$SEREIN_WEB_PORT" <<'PYPORT'
import socket, sys
ports = sys.argv[1:]
if len(set(ports)) != 2:
    raise SystemExit('API and Web ports must be different.')
for port in ports:
    try:
        n = int(port)
        if not 1 <= n <= 65535:
            raise ValueError()
        with socket.socket() as sock:
            sock.settimeout(1)
            if sock.connect_ex(('127.0.0.1', n)) == 0:
                raise SystemExit(f'Port {n} already has a listener; stop it before starting Serein.')
    except ValueError:
        raise SystemExit(f'Invalid port: {port}')
PYPORT

# Provision a random, persistent *development-only* identity, never silently replace it.
# Recovery is discarded for this disposable environment; do not use this for production.
if [[ -z "${SEREIN_SERVER_IDENTITY_DIR:-}" ]]; then
  export SEREIN_SERVER_IDENTITY_DIR="$HOME/.local/share/serein-dev/server-identity"
  if [[ ! -e "$SEREIN_SERVER_IDENTITY_DIR" ]]; then
    mkdir -p "$(dirname "$SEREIN_SERVER_IDENTITY_DIR")"
    echo "Creating persistent disposable development server identity (not for production)."
    if ! cargo "+$RUST_TOOLCHAIN" run --locked --manifest-path "$ROOT/Cargo.toml" -p serein-api --bin generate_server_identity -- "$SEREIN_SERVER_IDENTITY_DIR" >/dev/null; then
      echo "Identity provisioning failed; inspect the directory, do not delete existing identity blindly." >&2
      exit 1
    fi
  fi
fi
if [[ ! -s "$SEREIN_SERVER_IDENTITY_DIR/identity.cert" || ! -s "$SEREIN_SERVER_IDENTITY_DIR/identity-private.key" ]]; then
  echo "Server identity is incomplete at $SEREIN_SERVER_IDENTITY_DIR; refusing to replace it." >&2
  exit 1
fi

export MAIL_DELIVERY="${MAIL_DELIVERY:-disabled}"
export MAIL_FROM="${MAIL_FROM:-Serein <no-reply@example.com>}"
export RUST_LOG="${RUST_LOG:-serein_api=info,tower_http=info}"

case "$MAIL_DELIVERY" in
  disabled)
    echo "Email delivery is disabled: registration/OTP email flows cannot be tested until a test mail provider is configured." >&2
    ;;
  api)
    if [[ -z "${MAIL_API_KEY:-}" || -z "${MAIL_FROM:-}" ]]; then
      echo "MAIL_DELIVERY=api requires MAIL_API_KEY and MAIL_FROM; refusing a misleading startup." >&2
      exit 2
    fi
    ;;
  smtp)
    if [[ -z "${SMTP_HOST:-}" || -z "${MAIL_FROM:-}" ]] ||
       { [[ -n "${SMTP_USERNAME:-}" ]] && [[ -z "${SMTP_PASSWORD:-}" ]]; } ||
       { [[ -z "${SMTP_USERNAME:-}" ]] && [[ -n "${SMTP_PASSWORD:-}" ]]; }; then
      echo "MAIL_DELIVERY=smtp requires SMTP_HOST, MAIL_FROM and paired optional SMTP credentials." >&2
      exit 2
    fi
    ;;
  *)
    echo "MAIL_DELIVERY must be disabled, api, or smtp." >&2
    exit 2
    ;;
esac

if [[ ! -s frontend/web/serein_core.wasm ]]; then
  echo "The ignored WebAssembly core is missing; run .devcontainer/codespaces-setup.sh first." >&2
  exit 1
fi

# --- the native QUIC/MOQT call relay ----------------------------------------------
# Browser WebTransport/HTTP3 is not implemented. Native listener startup is not
# proof that a browser call, an external UDP tunnel, or E2EE media works.
export SEREIN_QUIC_LISTEN_ADDR="${SEREIN_QUIC_LISTEN_ADDR:-0.0.0.0:9443}"
QUIC_PORT="${SEREIN_QUIC_LISTEN_ADDR##*:}"
QUIC_TLS_DIR="${SEREIN_QUIC_TLS_DIR:-$ROOT/.devcontainer/tls}"
CALL_RELAY_STATE=""
if [[ -z "${SEREIN_QUIC_TLS_CERT_PEM:-}" || -z "${SEREIN_QUIC_TLS_KEY_PEM:-}" ]]; then
  if python3 "$ROOT/scripts/dev_quic_tls.py" --out "$QUIC_TLS_DIR" >/dev/null 2>&1; then
    export SEREIN_QUIC_TLS_CERT_PEM="$QUIC_TLS_DIR/cert.pem"
    export SEREIN_QUIC_TLS_KEY_PEM="$QUIC_TLS_DIR/key.pem"
    CALL_RELAY_STATE="enabled on UDP $QUIC_PORT (dev CA-signed certificate in $QUIC_TLS_DIR)"
    # Trust for native command-line clients only; browser trust is separate and
    # must not be inferred from this process environment.
    export SSL_CERT_FILE="${SSL_CERT_FILE:-$QUIC_TLS_DIR/ca-cert.pem}"
    export SSL_CERT_DIR="${SSL_CERT_DIR:-/etc/ssl/certs}"
  else
    unset SEREIN_QUIC_LISTEN_ADDR
    CALL_RELAY_STATE="DISABLED - could not create TLS material; calls cannot connect"
  fi
else
  CALL_RELAY_STATE="enabled on UDP $QUIC_PORT (configured certificate)"
fi

# A tunnel publishes the relay at a host and port of its own choosing. When one is in use the
# operator names it here, and every ticket tells clients to dial that instead — while still
# verifying the certificate against the HTTPS origin's name, so the tunnel can move transport
# but never trust. See CODESPACES.md ("Call relay") for the provider runbook.
if [[ -n "${SEREIN_QUIC_PUBLIC_ENDPOINT:-}" ]]; then
  CALL_RELAY_STATE="$CALL_RELAY_STATE; advertised to clients at ${SEREIN_QUIC_PUBLIC_ENDPOINT} (tunnelled)"
elif [[ -n "${SEREIN_QUIC_PUBLIC_HOST:-}" ]]; then
  CALL_RELAY_STATE="$CALL_RELAY_STATE; advertised to clients at ${SEREIN_QUIC_PUBLIC_HOST}:${QUIC_PORT} (tunnelled)"
fi
if [[ -n "${CODESPACE_NAME:-}" && -z "${SEREIN_QUIC_PUBLIC_ENDPOINT:-}" && -z "${SEREIN_QUIC_PUBLIC_HOST:-}" ]]; then
  # Codespaces forwards TCP ports, not UDP. Without a tunnel the relay is reachable only from
  # inside the container, so say so instead of letting a silent timeout look like a broken call.
  CALL_RELAY_STATE="$CALL_RELAY_STATE; Codespaces forwards TCP only - QUIC/UDP $QUIC_PORT is reachable from inside this container until you attach a UDP tunnel (see CODESPACES.md)"
fi
export SEREIN_CALL_RELAY_STATE="$CALL_RELAY_STATE"

printf 'Starting Serein %s: Web on %s:%s; API on %s; PostgreSQL %s.\n' \
  "$(cat VERSION)" "$SEREIN_WEB_LISTEN_HOST" "$SEREIN_WEB_PORT" "$LISTEN_ADDR" \
  "$(if [[ "$LOCAL_DATABASE" == true ]]; then printf 'local persistent volume'; else printf 'explicit external dev DB'; fi)"
printf 'Call relay: %s\n' "$SEREIN_CALL_RELAY_STATE"
if [[ -n "${SEREIN_WEBTRANSPORT_LISTEN_ADDR:-}" ]]; then
  printf 'Web calls: EXPERIMENTAL WebTransport listener configured on %s (origin %s); browser interoperability and external UDP reachability must be verified.\n' \
    "$SEREIN_WEBTRANSPORT_LISTEN_ADDR" "${SEREIN_WEBTRANSPORT_ORIGIN:-unset}"
else
  printf 'Web calls: NOT CONFIGURED - experimental HTTP/3 WebTransport listener is off until all SEREIN_WEBTRANSPORT_* variables and a browser-reachable UDP endpoint are configured (see CODESPACES.md).\n'
fi
printf 'Native calls: relay status above is a local prerequisite, not proof of reachability or a live call.\n'
printf 'UDP tunnel: in another terminal run bash scripts/udp-tunnel.sh --check; configure an available provider there.\n'
printf 'Set SEREIN_QUIC_PUBLIC_ENDPOINT in THIS shell before ./start.sh; a value is configuration, not a verified tunnel.\n'
printf 'Check after startup: bash scripts/codespaces-call-check.sh (does not modify the database).\n'
printf 'Open forwarded Web port %s; API port %s serves API status only. Stop with Ctrl-C; local DB persists. Do not use docker compose down -v unless intentionally erasing test data.\n' "$SEREIN_WEB_PORT" "$API_PORT"

API_PID=""
WEB_PID=""
cleanup() {
  local status=$?
  trap - EXIT INT TERM
  if [[ -n "$WEB_PID" ]]; then kill "$WEB_PID" 2>/dev/null || true; fi
  if [[ -n "$API_PID" ]]; then kill "$API_PID" 2>/dev/null || true; fi
  [[ -z "$WEB_PID" ]] || wait "$WEB_PID" 2>/dev/null || true
  [[ -z "$API_PID" ]] || wait "$API_PID" 2>/dev/null || true
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

(cargo "+$RUST_TOOLCHAIN" run --manifest-path "$ROOT/Cargo.toml" -p serein-api --bin serein-api) &
API_PID=$!
API_PORT="${LISTEN_ADDR##*:}"
python3 - "$API_PORT" "$API_PID" <<'PY'
import os,sys,time,urllib.error,urllib.request
url=f'http://127.0.0.1:{sys.argv[1]}/healthz'
pid=int(sys.argv[2])
for _ in range(600):
    try:
        with urllib.request.urlopen(url,timeout=2) as response:
            if response.status == 200:
                print('Serein API health check passed.')
                raise SystemExit(0)
    except (OSError, urllib.error.URLError):
        try:
            os.kill(pid, 0)
        except OSError:
            print('Serein API process exited before becoming healthy.',file=sys.stderr)
            raise SystemExit(1)
        time.sleep(1)
print('Serein API did not become healthy within 600 seconds.',file=sys.stderr)
raise SystemExit(1)
PY

node scripts/codespaces-web-server.mjs &
WEB_PID=$!
python3 - "$SEREIN_WEB_PORT" <<'PY'
import sys,time,urllib.error,urllib.request
base=f'http://127.0.0.1:{sys.argv[1]}'
for _ in range(30):
    try:
        for path in ('/status.html','/app.js'):
            request=urllib.request.Request(base+path,method='HEAD')
            with urllib.request.urlopen(request,timeout=2) as response:
                if response.status != 200:
                    raise RuntimeError(f'{path} returned HTTP {response.status}')
        print('Serein Web client health check passed.')
        break
    except (OSError, urllib.error.URLError, RuntimeError):
        if _ == 29:
            print('Serein Web client did not become healthy within 30 seconds.',file=sys.stderr)
            raise SystemExit(1)
        time.sleep(1)
PY
# Re-check the running process after API/Web health, not merely the configured
# environment. Failure blocks calling but must not stop unrelated messaging.
printf '\nChecking call prerequisites (informational; messaging stays available):\n'
if ! bash "$ROOT/scripts/codespaces-call-check.sh" "$API_PORT" "$SEREIN_WEB_PORT" "$QUIC_PORT"; then
  printf 'Call prerequisites are incomplete; see the reasons above. No browser call is ready.\n'
fi

set +e
wait -n "$API_PID" "$WEB_PID"
status=$?
set -e
exit "$status"
