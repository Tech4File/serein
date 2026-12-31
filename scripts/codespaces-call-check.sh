#!/usr/bin/env bash
# Diagnose local call prerequisites without claiming end-to-end readiness.
# Browser calling requires its separately configured WebTransport/HTTP3 listener;
# a bound listener or a built native client does not prove Web calling works.
# This check does not start services or access account databases.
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

# Fetch health once: the same response establishes API reachability and relay facts.
HEALTH_JSON="$(python3 - "$API_PORT" <<'PYHEALTH'
import sys, urllib.request
try:
    with urllib.request.urlopen(f'http://127.0.0.1:{sys.argv[1]}/healthz', timeout=3) as response:
        print(response.read().decode('utf-8') if response.status == 200 else '')
except Exception:
    print('')
PYHEALTH
)"
if [[ -n "$HEALTH_JSON" ]]; then pass "API answers /healthz on $API_PORT"
else fail "API does not answer /healthz on $API_PORT (start it with ./start.sh)"; fi
RELAY_JSON="$(python3 - "$HEALTH_JSON" <<'PYRELAY'
import json, sys
try:
    data = json.loads(sys.argv[1])
    relay = data.get('call_relay') or {}
    print(json.dumps(relay if isinstance(relay, dict) else {}))
except (ValueError, TypeError, AttributeError):
    print('{}')
PYRELAY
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
  info "this diagnostic shell configures SEREIN_QUIC_PUBLIC_ENDPOINT=$PUBLIC_ENDPOINT; the running API and external reachability have not been verified"
elif [[ -n "$PUBLIC_HOST" ]]; then
  info "this diagnostic shell configures SEREIN_QUIC_PUBLIC_HOST=$PUBLIC_HOST; the running API and external reachability have not been verified"
elif [[ -n "${CODESPACE_NAME:-}" ]]; then
  fail "no public relay endpoint is configured: Codespaces forwards TCP only, so calls reach this container but not your desk"
  info "attach a UDP tunnel (bash scripts/udp-tunnel.sh --check) and set SEREIN_QUIC_PUBLIC_ENDPOINT"
else
  info "no tunnelled endpoint configured; tickets name the origin host (fine for a host that has public UDP)"
fi

# Browser trust is checked by the browser itself, not this shell's SSL_CERT_FILE.
info "browser trust of the eventual WebTransport certificate must be verified on the browser device"
WEBTRANSPORT_STATE="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("webtransport", "unknown"))' "$RELAY_JSON")"
case "$WEBTRANSPORT_STATE" in
  listener_started_draft02_profile_browser_interop_unverified)
    pass "the running API reports a WebTransport listener (draft-02 profile)"
    fail "browser interoperability and encrypted call readiness are unverified; listener presence is not proof of a call"
    ;;
  unknown)
    fail "the running API does not report WebTransport support; browser calling cannot be assumed ready"
    ;;
  *)
    fail "running API reports WebTransport=$WEBTRANSPORT_STATE; browser calling cannot be assumed ready"
    ;;
esac

# 5. Check local call module files (not proof that the browser fetched them).
missing=()
for module in web-call-transport.js call-session-control.js call-control-consumer.js call-handshake-coordinator.js \
  call-audio-session.js call-media-readiness.js call-permissions.js call-media-evidence.js; do
  [[ -s "$ROOT/frontend/web/$module" ]] || missing+=("$module")
done
if [[ ${#missing[@]} -eq 0 ]]; then
  pass "Web call module files are present (serving and browser execution are not checked)"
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
  info "An eventual WebTransport endpoint also needs browser-reachable UDP and a browser-trusted certificate."
fi

if [[ $failures -eq 0 ]]; then
  echo "Local prerequisites passed; this check does not prove a browser or device call."
  exit 0
fi
echo "Call readiness: $failures problem(s) above. Calls will not connect until they are fixed." >&2
exit 1
