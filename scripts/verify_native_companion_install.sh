#!/usr/bin/env bash
# Install the native call companion into a throwaway HOME and prove the installed host runs.
#
# `--install-host` writes into the real user's browser configuration, so no test suite may
# call it against the real HOME. This harness sandboxes HOME and XDG_CONFIG_HOME, performs
# the documented install, and then speaks real Chromium Native Messaging framing to the
# *installed* copy — because "the installer exited 0" has never been evidence that a browser
# could actually launch the host it registered.
#
# Usage: scripts/verify_native_companion_install.sh [binary]
# Default binary: target/debug/serein_call_companion
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BINARY="${1:-$ROOT/target/debug/serein_call_companion}"
MANIFEST="$ROOT/apps/web-call-companion/manifest.json"
[[ -x "$BINARY" ]] || { echo "missing companion binary: $BINARY" >&2; exit 1; }

SANDBOX="$(mktemp -d)"
trap 'rm -rf "$SANDBOX"' EXIT
export HOME="$SANDBOX/home"
export XDG_CONFIG_HOME="$SANDBOX/home/.config"
mkdir -p "$HOME"

failures=0
check() { # label expected actual
  if [[ "$2" == "$3" ]]; then printf '  PASS  %s -> %s\n' "$1" "$3"
  else printf '  FAIL  %s -> %s (expected %s)\n' "$1" "$3" "$2"; failures=$((failures+1)); fi
}

echo "== 1/4 the committed extension identity =="
DERIVED="$(python3 "$ROOT/scripts/sync_extension_identity.py" --check >/dev/null && python3 - "$MANIFEST" <<'PY'
import base64, hashlib, json, sys
key = json.load(open(sys.argv[1]))["key"]
spki = base64.b64decode(key + "=" * (-len(key) % 4))
digest = hashlib.sha256(spki).digest()[:16]
print("".join("abcdefghijklmnop"[n] for byte in digest for n in (byte >> 4, byte & 15)))
PY
)"
INSTALLER_ID="$("$BINARY" --extension-id "$MANIFEST")"
check "the installer derives the committed extension ID" "$DERIVED" "$INSTALLER_ID"

echo "== 2/4 install into a sandboxed HOME =="
"$BINARY" --install-host chrome --extension-manifest "$MANIFEST"
HOST_MANIFEST="$XDG_CONFIG_HOME/google-chrome/NativeMessagingHosts/com.serein.call_companion.json"
INSTALLED="$HOME/.local/lib/serein-call-companion/serein_call_companion"
[[ -f "$HOST_MANIFEST" ]] || { echo "  FAIL  host manifest was not written"; exit 1; }
[[ -x "$INSTALLED" ]] || { echo "  FAIL  companion executable was not installed"; exit 1; }
python3 - "$HOST_MANIFEST" "$INSTALLED" "$INSTALLER_ID" <<'PY' || exit 1
import json, sys
manifest = json.load(open(sys.argv[1]))
installed, extension_id = sys.argv[2], sys.argv[3]
problems = []
if manifest.get("name") != "com.serein.call_companion": problems.append("host name")
if manifest.get("path") != installed: problems.append("path does not point at the installed copy")
if manifest.get("type") != "stdio": problems.append("type")
if manifest.get("allowed_origins") != [f"chrome-extension://{extension_id}/"]:
    problems.append(f"allowed_origins={manifest.get('allowed_origins')!r}")
if "allowed_extensions" in manifest: problems.append("a Chrome host must not carry Firefox allowed_extensions")
for problem in problems:
    print(f"  FAIL  host manifest: {problem}")
sys.exit(1 if problems else 0)
PY
echo "  PASS  the host manifest names exactly the derived origin and the installed binary"

echo "== 3/4 the installed host answers real Native Messaging framing =="
python3 - "$INSTALLED" <<'PY' || exit 1
import json, struct, subprocess, sys
process = subprocess.Popen([sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE)
def rpc(method):
    body = json.dumps({'version': 1, 'id': 'install-probe-0123456789', 'method': method}).encode()
    process.stdin.write(struct.pack('<I', len(body)) + body)
    process.stdin.flush()
    length = struct.unpack('<I', process.stdout.read(4))[0]
    return json.loads(process.stdout.read(length))
try:
    hello = rpc('hello')
    result = hello.get('result') or {}
    ok = (hello.get('ok') is True and result.get('native_host') == 'serein-call-companion'
          and result.get('call_transport_ready') is False and result.get('media_ready') is False
          and result.get('call_connected') is False)
    print(('  PASS  ' if ok else '  FAIL  '), 'the installed host answers hello honestly ->',
          json.dumps(result))
    sys.exit(0 if ok else 1)
finally:
    try: process.stdin.close()
    except Exception: pass
    try: process.wait(timeout=10)
    except subprocess.TimeoutExpired: process.kill()
PY

echo "== 4/4 the installer refuses the ways it could silently disable itself =="
"$BINARY" --install-host chrome --extension-manifest "$MANIFEST" >/dev/null 2>&1 \
  && { echo "  FAIL  a second install overwrote an existing host"; failures=$((failures+1)); } \
  || echo "  PASS  a second install is refused"
"$BINARY" --install-host chrome aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --extension-manifest "$MANIFEST" >/dev/null 2>&1 \
  && { echo "  FAIL  an ID that the manifest does not derive was accepted"; failures=$((failures+1)); } \
  || echo "  PASS  an ID the manifest does not derive is refused"
"$BINARY" --install-host chrome >/dev/null 2>&1 \
  && { echo "  FAIL  an install with no ID and no manifest was accepted"; failures=$((failures+1)); } \
  || echo "  PASS  an install with no ID and no manifest is refused"
FIREFOX_HOME="$SANDBOX/firefox-home"; mkdir -p "$FIREFOX_HOME"
HOME="$FIREFOX_HOME" XDG_CONFIG_HOME="$FIREFOX_HOME/.config" "$BINARY" --install-host firefox >/dev/null 2>&1 \
  && echo "  PASS  Firefox installs under its fixed manifest ID without an explicit argument" \
  || { echo "  FAIL  Firefox install without an explicit ID"; failures=$((failures+1)); }

if (( failures > 0 )); then
  echo "FAILED: $failures check(s)"
  exit 1
fi
echo "all native companion install checks passed"
