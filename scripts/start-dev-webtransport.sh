#!/usr/bin/env bash
# Lightweight dev-only launcher for testing Serein browser WebTransport in Codespaces
# behind a free UDP tunnel (e.g. playit.gg or Tailscale).
#
# Does NOT modify main app code, install third-party agents automatically, or add
# any WebRTC/WebSocket/HTTP calling fallback. Generates a disposable <=13-day
# self-signed ECDSA P-256 cert (required by Chrome/Edge serverCertificateHashes)
# in the gitignored .devcontainer/tls/ directory, exports all 6 SEREIN_WEBTRANSPORT_*
# variables, and execs ./start.sh.
#
# Usage:
#   bash scripts/start-dev-webtransport.sh <tunnel-host>:<tunnel-port>
#
# Optional env overrides:
#   SEREIN_WEBTRANSPORT_LISTEN_ADDR   (default: 0.0.0.0:9444)
#   SEREIN_WEBTRANSPORT_ORIGIN        (default: https://${CODESPACE_NAME}-5173.${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN})
#   SEREIN_QUIC_PUBLIC_ENDPOINT       (optional: native QUIC relay public host:port)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

AUTHORITY="${1:-${SEREIN_WEBTRANSPORT_PUBLIC_AUTHORITY:-}}"
if [[ -z "$AUTHORITY" ]]; then
  cat <<'EOF' >&2
Usage:
  bash scripts/start-dev-webtransport.sh <tunnel-host>:<tunnel-port>

Lightweight free UDP tunnel setup (one-time in a second Codespace terminal):
  1. Download playit agent (single static binary, ~10 MB, no root/VPN needed):
       curl -fsSL https://github.com/playit-cloud/playit-agent/releases/latest/download/playit-linux-amd64 -o ~/.local/bin/playit
       chmod +x ~/.local/bin/playit
  2. Run:  playit
     In your playit dashboard create a tunnel:
       type: UDP   local IP: 127.0.0.1   local port: 9444
  3. Keep `playit` running, copy the public <host>:<port>, then run here:
       bash scripts/start-dev-webtransport.sh <host>:<port>

Alternatively, with Tailscale:
  bash scripts/udp-tunnel.sh --provider tailscale
  bash scripts/start-dev-webtransport.sh <tailnet-ip>:9444
EOF
  exit 2
fi

AUTHORITY="$(printf '%s' "$AUTHORITY" | tr '[:upper:]' '[:lower:]')"
if ! python3 - "$AUTHORITY" <<'PY'
import sys
raw = sys.argv[1]
if raw.startswith('['):
    host, sep, tail = raw[1:].partition(']')
    if not sep or not tail.startswith(':'):
        raise SystemExit(1)
    port_s = tail[1:]
else:
    host, sep, port_s = raw.rpartition(':')
    if not sep or ':' in host or not host:
        raise SystemExit(1)
port = int(port_s)
if not (1 <= port <= 65535) or port == 443:
    raise SystemExit(1)
PY
then
  echo "Invalid <tunnel-host>:<tunnel-port> '$AUTHORITY' (must include an explicit non-443 port)." >&2
  exit 2
fi

if [[ -f .env ]]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

ORIGIN="${SEREIN_WEBTRANSPORT_ORIGIN:-}"
if [[ -z "$ORIGIN" && -n "${CODESPACE_NAME:-}" && -n "${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN:-}" ]]; then
  ORIGIN="https://${CODESPACE_NAME}-5173.${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN}"
fi
if [[ -z "$ORIGIN" || "$ORIGIN" != https://* ]]; then
  echo "Set SEREIN_WEBTRANSPORT_ORIGIN=https://<your-web-origin> (e.g. your forwarded 5173 HTTPS URL)." >&2
  exit 2
fi

# Append ORIGIN to ALLOWED_WEB_ORIGINS if not already present (preserving any .env entries).
ALLOWED_WEB_ORIGINS="$(python3 - "${ALLOWED_WEB_ORIGINS:-}" "$ORIGIN" <<'PY'
import sys
existing = [item.strip() for item in sys.argv[1].split(',') if item.strip()]
origin = sys.argv[2].strip()
if origin not in existing:
    existing.append(origin)
print(','.join(existing))
PY
)"
export ALLOWED_WEB_ORIGINS

WT_LISTEN="${SEREIN_WEBTRANSPORT_LISTEN_ADDR:-0.0.0.0:9444}"
TLS_DIR="${SEREIN_QUIC_TLS_DIR:-$ROOT/.devcontainer/tls}"
WT_CERT="$TLS_DIR/wt-cert.pem"
WT_KEY="$TLS_DIR/wt-key.pem"
mkdir -p "$TLS_DIR"

HOST_ONLY="$(python3 - "$AUTHORITY" <<'PY'
import sys
raw = sys.argv[1]
if raw.startswith('['):
    print(raw[1:].split(']', 1)[0])
else:
    print(raw.rsplit(':', 1)[0])
PY
)"

SAN_ENTRY="$(python3 - "$HOST_ONLY" <<'PY'
import ipaddress, sys
h = sys.argv[1]
try:
    ipaddress.ip_address(h)
    print(f"IP:{h}")
except ValueError:
    print(f"DNS:{h}")
PY
)"

# Always create a fresh <=13-day self-signed ECDSA P-256 cert when missing, expired,
# or within 24 hours of expiry (Chrome/Edge serverCertificateHashes requires <=14 days).
need_cert=true
if [[ -s "$WT_CERT" && -s "$WT_KEY" ]]; then
  if openssl x509 -in "$WT_CERT" -noout -checkend 86400 >/dev/null 2>&1; then
    if openssl x509 -in "$WT_CERT" -noout -ext subjectAltName 2>/dev/null | grep -Fq "$HOST_ONLY"; then
      need_cert=false
    fi
  fi
fi

if [[ "$need_cert" == true ]]; then
  echo "Generating 13-day self-signed ECDSA P-256 WebTransport cert for $HOST_ONLY in $TLS_DIR..."
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -nodes -keyout "$WT_KEY" -out "$WT_CERT" \
    -days 13 -subj "/CN=$HOST_ONLY" \
    -addext "subjectAltName=$SAN_ENTRY,DNS:localhost,IP:127.0.0.1" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature" \
    -addext "extendedKeyUsage=serverAuth" >/dev/null 2>&1
  chmod 600 "$WT_KEY"
fi

# Read the exact certificate NotAfter as Unix seconds (guaranteed <=13 days from issue).
NOT_AFTER="$(python3 - "$WT_CERT" <<'PY'
import datetime, subprocess, sys
out = subprocess.check_output(["openssl", "x509", "-in", sys.argv[1], "-noout", "-enddate"], text=True).strip()
_, val = out.split("=", 1)
dt = datetime.datetime.strptime(val, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
# Subtract 60s margin so backend's (now - 60s) window is always strictly <= 14 days.
print(int(dt.timestamp()) - 60)
PY
)"

export SEREIN_WEBTRANSPORT_LISTEN_ADDR="$WT_LISTEN"
export SEREIN_WEBTRANSPORT_PUBLIC_AUTHORITY="$AUTHORITY"
export SEREIN_WEBTRANSPORT_ORIGIN="$ORIGIN"
export SEREIN_WEBTRANSPORT_TLS_CERT_PEM="$WT_CERT"
export SEREIN_WEBTRANSPORT_TLS_KEY_PEM="$WT_KEY"
export SEREIN_WEBTRANSPORT_CERT_NOT_AFTER="$NOT_AFTER"

cat <<EOF
Dev WebTransport configuration ready:
  Listen    : UDP $SEREIN_WEBTRANSPORT_LISTEN_ADDR
  Authority : $SEREIN_WEBTRANSPORT_PUBLIC_AUTHORITY
  Origin    : $SEREIN_WEBTRANSPORT_ORIGIN
  Cert      : $SEREIN_WEBTRANSPORT_TLS_CERT_PEM (<=13 days, ECDSA P-256)
  NotAfter  : $SEREIN_WEBTRANSPORT_CERT_NOT_AFTER
  Allowed   : $ALLOWED_WEB_ORIGINS

Launching ./start.sh...
EOF

exec bash "$ROOT/start.sh"
