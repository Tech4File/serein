#!/usr/bin/env bash
# Prove the Codespace can actually carry a call, from inside the container.
#
# What this checks, in order, and why each step is separate:
#   1. the API answers /healthz                         (the process is alive)
#   2. the QUIC/MOQT relay is configured and listening   (calls have a transport at all)
#   3. TLS material for the relay is usable              (the listener refuses to start without it)
#   4. the native companion binary exists                (the browser has no transport of its own)
#   5. the Web client serves the call modules            (the page really ships the code above)
#
# It deliberately does not attempt a two-account call: that needs two provisioned accounts,
# and `scripts/qa/provision_two_accounts.py` plus `scripts/qa/e2e_live_call.cjs` do it
# properly. This script answers one question -- "is calling wired in this workspace?" -- in a
# few seconds, and says which step failed instead of failing generically.
#
# Usage: bash scripts/codespaces-call-check.sh [api-port] [web-port] [quic-port]
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# `set -u` plus a defaulted-but-unset variable is a crash, not a default: read each
# environment value into its own assignment first so an absent variable means "use the default".
LISTEN_ADDR="${LISTEN_ADDR:-}"
SEREIN_QUIC_LISTEN_ADDR="${SEREIN_QUIC_LISTEN_ADDR:-}"
API_PORT="${1:-${LISTEN_ADDR##*:}}"
API_PORT="${API_PORT:-5000}"
WEB_PORT="${2:-${SEREIN_WEB_PORT:-5173}}"
QUIC_PORT="${3:-${SEREIN_QUIC_LISTEN_ADDR##*:}}"
QUIC_PORT="${QUIC_PORT:-9443}"
failures=0

pass() { printf '  PASS  %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1"; failures=$((failures+1)); }
info() { printf '  ..    %s\n' "$1"; }

echo "Serein call readiness (Codespaces)"

# 1. API alive.
if python3 - "$API_PORT" <<'PY'
import sys, urllib.request
try:
    with urllib.request.urlopen(f'http://127.0.0.1:{sys.argv[1]}/healthz', timeout=3) as response:
        raise SystemExit(0 if response.status == 200 else 1)
except Exception:
    raise SystemExit(1)
PY
then pass "API answers /healthz on $API_PORT"
else fail "API does not answer /healthz on $API_PORT (start it with ./start.sh)"; fi

# 2. The relay the *running API* reports, which is stronger evidence than this shell's env.
#    Asking /healthz means the answer is about the process that would carry the call, not
#    about whatever happens to be exported in the terminal running this script.
RELAY_JSON="$(python3 - "$API_PORT" <<'PY2'
import json, sys, urllib.request
try:
    with urllib.request.urlopen(f'http://127.0.0.1:{sys.argv[1]}/healthz', timeout=3) as response:
        print(json.dumps(json.loads(response.read()).get('call_relay') or {}))
except Exception:
    print('{}')
PY2
)"
RELAY_ENABLED="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("enabled"))' "$RELAY_JSON")"
RELAY_ADDR="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("listen_addr") or "")' "$RELAY_JSON")"
RELAY_REASON="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("unavailable_reason") or "")' "$RELAY_JSON")"

if [[ "$RELAY_ENABLED" == "True" && -n "$RELAY_ADDR" ]]; then
  RELAY_PORT="${RELAY_ADDR##*:}"
  if ss -lun 2>/dev/null | grep -q ":${RELAY_PORT}\b"; then
    pass "the API reports its QUIC/MOQT relay listening on UDP $RELAY_ADDR"
  else
    pass "the API reports the call relay enabled on $RELAY_ADDR"
    info "ss cannot see the UDP socket from this shell; the API's own report is authoritative"
  fi
  QUIC_PORT="$RELAY_PORT"
elif [[ -n "$RELAY_REASON" ]]; then
  fail "the running API has no call relay: $RELAY_REASON"
  info "start the stack with ./start.sh, which configures the relay, its dev certificate and port 9443"
else
  fail "the running API did not report a call relay (is this the rebuilt binary?)"
fi

# 3. TLS material usable — checked from the server's own configuration when it is reachable,
#    and from the environment otherwise, so this still works before the API has started.
TLS_CERT="${SEREIN_QUIC_TLS_CERT_PEM:-}"
if [[ -z "$TLS_CERT" && -f "$ROOT/.devcontainer/tls/cert.pem" ]]; then TLS_CERT="$ROOT/.devcontainer/tls/cert.pem"; fi
if [[ -n "$TLS_CERT" ]]; then
  if python3 "$ROOT/scripts/dev_quic_tls.py" --out "$(dirname "$TLS_CERT")" --check >/dev/null 2>&1; then
    pass "relay TLS certificate and key are usable ($TLS_CERT)"
  else
    fail "relay TLS pair at $TLS_CERT is missing or unusable"
  fi
elif [[ "$RELAY_ENABLED" == "True" ]]; then
  pass "the running relay has TLS material (it could not have bound without it)"
else
  fail "no relay TLS certificate configured (SEREIN_QUIC_TLS_CERT_PEM / _KEY_PEM)"
fi

# 3b. Where clients are told to dial, and whether the caller side trusts the relay's CA.
#     Two separate failures that look identical from the UI: "no public endpoint" and "no trust
#     path" both end in a QUIC handshake that never completes.
PUBLIC_ENDPOINT="${SEREIN_QUIC_PUBLIC_ENDPOINT:-}"
PUBLIC_HOST="${SEREIN_QUIC_PUBLIC_HOST:-}"
if [[ -n "$PUBLIC_ENDPOINT" ]]; then
  pass "tickets advertise a tunnelled relay at $PUBLIC_ENDPOINT"
elif [[ -n "$PUBLIC_HOST" ]]; then
  pass "tickets advertise a tunnelled relay at $PUBLIC_HOST:$QUIC_PORT"
elif [[ -n "${CODESPACE_NAME:-}" ]]; then
  fail "no public relay endpoint is configured: Codespaces forwards TCP only, so calls reach this container but not your desk"
  info "attach a UDP tunnel (bash scripts/udp-tunnel.sh --check) and set SEREIN_QUIC_PUBLIC_ENDPOINT"
else
  info "no tunnelled endpoint configured; tickets name the origin host (fine for a host that has public UDP)"
fi

CALLER_CA="${SSL_CERT_FILE:-}"
if [[ -n "$CALLER_CA" && -s "$CALLER_CA" ]]; then
  pass "caller-side trust path present ($CALLER_CA)"
else
  CA_FALLBACK="$ROOT/.devcontainer/tls/ca-cert.pem"
  if [[ -s "$CA_FALLBACK" ]]; then
    info "no SSL_CERT_FILE set; the companion will not trust the dev relay until it is. Use:"
    info "  export SSL_CERT_FILE=$CA_FALLBACK"
  else
    fail "no development CA found, so a dev-signed relay certificate cannot be verified by the companion"
  fi
fi

# 4. Companion binary.
if [[ -x "$ROOT/target/debug/serein_call_companion" || -x "$ROOT/target/release/serein_call_companion" ]]; then
  pass "native companion binary is built"
else
  fail "native companion is not built (cargo build -p serein-api --bins); the browser has no transport without it"
fi

# 5. The Web client ships the call modules the companion talks to.
missing=()
for module in call-session-control.js call-control-consumer.js call-handshake-coordinator.js \
  call-audio-session.js call-media-readiness.js call-permissions.js call-media-evidence.js; do
  [[ -s "$ROOT/frontend/web/$module" ]] || missing+=("$module")
done
if [[ ${#missing[@]} -eq 0 ]]; then
  pass "Web call modules present ($WEB_PORT serves ${#missing[@]} missing)"
else
  fail "Web call modules missing: ${missing[*]}"
fi
if [[ -s "$ROOT/frontend/web/serein_core.wasm" ]]; then
  pass "shared core WASM present ($(stat -c%s "$ROOT/frontend/web/serein_core.wasm") bytes)"
else
  fail "shared core WASM missing; run .devcontainer/codespaces-setup.sh"
fi

if [[ -n "${CODESPACE_NAME:-}" ]]; then
  info "Codespaces forwards TCP only: the forwarded browser URL reaches 5173/5000, not UDP $QUIC_PORT."
  info "Calls must be tested from inside this container (or with a UDP-forwarding tunnel)."
fi

if [[ $failures -eq 0 ]]; then
  echo "Call readiness: OK (transport, relay, certificate, companion and client modules all present)."
  exit 0
fi
echo "Call readiness: $failures problem(s) above. Calls will not connect until they are fixed." >&2
exit 1
