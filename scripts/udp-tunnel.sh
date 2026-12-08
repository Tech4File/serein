#!/usr/bin/env bash
# Attach a public UDP endpoint to the local call relay.
#
# Why this exists: calling is QUIC/MOQT over UDP with no fallback, and a Codespace forwards TCP
# only. Something has to relay UDP from the outside world to the relay's port inside the
# container. This script does not invent that something - it reports which of the supported
# mechanisms is installed, runs the one you pick, and prints the endpoint to advertise.
#
# It deliberately installs nothing: downloading a third-party tunnel agent is your decision, not
# a side effect of running a project script. `--check` tells you what is missing and how to get it.
#
# Usage:
#   scripts/udp-tunnel.sh --check                 # what is available on this machine
#   scripts/udp-tunnel.sh --provider playit       # start the playit agent (must already be installed)
#   scripts/udp-tunnel.sh --provider socat        # start a UDP forwarder to the local relay
#   scripts/udp-tunnel.sh --provider tailscale    # report the tailnet address to advertise
#   scripts/udp-tunnel.sh --provider none         # in-container testing only
set -uo pipefail

RELAY_PORT="${SEREIN_QUIC_LISTEN_ADDR:-0.0.0.0:9443}"
RELAY_PORT="${RELAY_PORT##*:}"
PUBLIC_PORT="${SEREIN_TUNNEL_PUBLIC_PORT:-41234}"
PROVIDER=""
MODE="start"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --provider) PROVIDER="${2:-}"; shift 2 ;;
    --check) MODE="check"; shift ;;
    --port) PUBLIC_PORT="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,20p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

have() { command -v "$1" >/dev/null 2>&1; }

report() {
  echo "Serein UDP tunnel helper"
  echo "  relay listens on UDP ${RELAY_PORT} (SEREIN_QUIC_LISTEN_ADDR)"
  echo "  playit.gg agent : $(have playit && echo installed || echo 'not installed  (https://playit.gg/download)')"
  echo "  tailscale       : $(have tailscale && echo installed || echo 'not installed  (https://tailscale.com/download)')"
  echo "  socat           : $(have socat && echo installed || echo 'not installed  (apt-get install socat)')"
  echo
  echo "A Codespace forwards TCP only, so without one of these the relay is reachable from"
  echo "inside the container but not from your desk. See CODESPACES.md for the runbook."
}

if [[ "$MODE" == "check" ]]; then
  report
  echo
  if [[ -n "${SEREIN_QUIC_PUBLIC_ENDPOINT:-}" ]]; then
    echo "Advertising to clients: ${SEREIN_QUIC_PUBLIC_ENDPOINT}"
  elif [[ -n "${SEREIN_QUIC_PUBLIC_HOST:-}" ]]; then
    echo "Advertising to clients: ${SEREIN_QUIC_PUBLIC_HOST}:${RELAY_PORT}"
  else
    echo "Advertising to clients: nothing - tickets name the origin host, so only in-container"
    echo "calls will connect. Set SEREIN_QUIC_PUBLIC_ENDPOINT once a tunnel is up."
  fi
  exit 0
fi

case "$PROVIDER" in
  none)
    echo "No tunnel. Calls work between endpoints inside this container only."
    exit 0
    ;;
  playit)
    have playit || { echo "playit agent is not installed; see https://playit.gg/download" >&2; exit 1; }
    cat <<EOF
Starting the playit agent. In the playit dashboard create a tunnel:
  type          : plain UDP
  local address : 127.0.0.1
  local port    : ${RELAY_PORT}
The dashboard then shows something like quiet-lake.playit.gg:41234. Export that exactly:

  export SEREIN_QUIC_PUBLIC_ENDPOINT=quiet-lake.playit.gg:41234

and start the stack with ./start.sh. On the caller's machine, point the companion at the
development CA so it trusts the relay:

  export SSL_CERT_FILE=/path/to/serein/.devcontainer/tls/ca-cert.pem

EOF
    exec playit
    ;;
  socat)
    have socat || { echo "socat is not installed; apt-get install socat" >&2; exit 1; }
    echo "Forwarding UDP ${PUBLIC_PORT} -> 127.0.0.1:${RELAY_PORT}"
    echo "Advertise this machine: export SEREIN_QUIC_PUBLIC_ENDPOINT=<its public name>:${PUBLIC_PORT}"
    exec socat -d -d "UDP4-LISTEN:${PUBLIC_PORT},fork,reuseaddr" "UDP4:127.0.0.1:${RELAY_PORT}"
    ;;
  tailscale)
    have tailscale || { echo "tailscale is not installed; see https://tailscale.com/download" >&2; exit 1; }
    address="$(tailscale ip -4 2>/dev/null | head -n1)"
    if [[ -z "$address" ]]; then
      echo "not connected to a tailnet; run: tailscale up --auth-key=<key>" >&2
      exit 1
    fi
    echo "Tailnet address: ${address}"
    echo "Advertise it: export SEREIN_QUIC_PUBLIC_ENDPOINT=${address}:${RELAY_PORT}"
    echo "The caller's machine must be on the same tailnet and must trust the relay's CA."
    ;;
  "")
    report
    echo
    echo "Pick one with --provider playit|tailscale|socat|none"
    exit 2
    ;;
  *)
    echo "unknown provider: $PROVIDER" >&2
    exit 2
    ;;
esac
