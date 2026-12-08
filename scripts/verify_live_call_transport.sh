#!/usr/bin/env bash
# End-to-end live-call verification against a real API + QUIC/MOQT hub.
#
# What this proves, and what it does not:
#
#   proven  — the shipping `serein_call_companion` binary, over real Native Messaging
#             framing, obtains a one-use ticket from the real HTTP API, verifies the
#             origin-pinned Serein server identity and a fresh signed proof, completes
#             TLS 1.3 + draft-22 MOQT setup over real UDP, receives the hub's
#             authenticated-device acknowledgement, and gets a real MOQT request answer
#             (`request is not authorized`) from the hub's own authorization path, and reports
#             the 94-byte server identity pin it accepted so the Web page can adopt it.
#   not proven — audio/video capture, codec, playback, or a second human endpoint. Those
#             need a browser with a microphone and a second device, neither of which
#             exists in this sandbox.
#
# Usage: scripts/verify_live_call_transport.sh <db-url> [api-base] [https-base]
# Requires: psql, python3, openssl, curl, and a built target/debug/serein_call_companion.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DB_URL="${1:?usage: verify_live_call_transport.sh <db-url> [api-base] [https-base]}"
API_BASE="${2:-http://127.0.0.1:8080}"
HTTPS_BASE="${3:-https://localhost:8443}"
COMPANION="${SEREIN_COMPANION:-$ROOT/target/debug/serein_call_companion}"
ACCOUNT="${SEREIN_PROBE_ACCOUNT:-alpha}"
PASSWORD="${SEREIN_PROBE_PASSWORD:-Serein-Test-1}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

[[ -x "$COMPANION" ]] || { echo "missing companion binary: $COMPANION" >&2; exit 1; }

echo "== 1/3 real server identity: certificate, pin and a fresh signed proof =="
python3 - "$API_BASE" "$WORK/handoff.json" <<'PY'
import base64, json, sys, urllib.request
api, out = sys.argv[1], sys.argv[2]
def b64u(raw): return base64.urlsafe_b64encode(raw).decode().rstrip('=')
with urllib.request.urlopen(api + '/.well-known/serein/server-identity', timeout=10) as r:
    document = json.loads(r.read())
certificate = base64.urlsafe_b64decode(document['certificate'] + '=' * (-len(document['certificate']) % 4))
assert certificate[:4] == b'SRID' and certificate[4] == 1, 'unexpected identity certificate layout'
# Layout: 0 MAGIC | 4 VERSION | 5 server_id(16) | 21 generation(8) | 29 identity_pub(65)
#         | 94 recovery_pub(65) | 159 sig_len(1) | 160.. recovery signature
identity_generation = certificate[21:29]
recovery = certificate[94:159]
assert recovery[0] == 4, 'recovery key is not an uncompressed P-256 point'
pin = b'SRIP' + bytes([1]) + certificate[5:21] + identity_generation + recovery
assert len(pin) == 94
challenge = bytes(range(1, 33))  # non-zero, as the pin/identity checks require
request = urllib.request.Request(
    api + '/.well-known/serein/server-identity',
    data=json.dumps({'challenge': b64u(challenge)}).encode(),
    method='POST', headers={'Content-Type': 'application/json'})
with urllib.request.urlopen(request, timeout=10) as r:
    proof = json.loads(r.read())
json.dump({'serverId': document['server_id'], 'certificateB64': document['certificate'],
           'pinB64': b64u(pin), 'proofChallengeB64': b64u(challenge),
           'proofSignatureB64': proof['signature']}, open(out, 'w'))
print('server id', document['server_id'], '| certificate', len(certificate), 'bytes | pin 94 bytes')
PY

echo "== 2/3 real account session and one-use QUIC ticket =="
python3 - "$DB_URL" "$API_BASE" "$HTTPS_BASE" "$ACCOUNT" "$PASSWORD" "$WORK/ticket.json" <<'PY'
import http.cookiejar, json, ssl, subprocess, sys, urllib.error, urllib.parse, urllib.request
db, api, https, account, password, out = sys.argv[1:7]
context = ssl.create_default_context()
# The sink is served by this sandbox's own test CA; trust exactly that bundle.
for candidate in ('/tmp/ca/ca.crt',):
    try:
        context.load_verify_locations(candidate); break
    except OSError:
        continue
# A sign-in code is rate-limited, so clear only this throwaway account's challenge.
subprocess.run(['psql', db, '-q', '-c',
                f"DELETE FROM email_verification_challenges WHERE user_id=(SELECT id FROM accounts WHERE username='{account}');"],
               check=False)
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
def call(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(api + path, data=data, method=method,
        headers={'Content-Type': 'application/json', 'Origin': 'https://localhost:8080'})
    try:
        with opener.open(request, timeout=20) as r: return r.status, json.loads(r.read() or b'{}')
    except urllib.error.HTTPError as e:
        raw = e.read()
        return e.code, (json.loads(raw) if raw.strip().startswith(b'{') else {'raw': raw[:200]})
def code_for(address):
    with urllib.request.urlopen(https + '/code/' + urllib.parse.quote(address, safe=''),
                                context=context, timeout=10) as r:
        return json.loads(r.read())['code']
status, _ = call('POST', '/api/v1/auth/login', {'identity': account, 'password': password})
assert status == 403, f'login should have demanded a sign-in code, got {status}'
code = code_for(f'{account}@serein.test')
status, body = call('POST', '/api/v1/auth/verify-login',
                    {'identity': account, 'password': password, 'code': code})
assert status == 200, f'verify-login failed: {status} {body}'
status, ticket = call('POST', '/api/v1/quic/session-ticket', {})
assert status == 200, f'ticket failed: {status} {ticket}'
json.dump(ticket, open(out, 'w'))
print('ticket', ticket['device_id'], 'port', ticket['quic_port'],
      'ttl', ticket['expires_in_seconds'], 'seconds')
PY

echo "== 3/3 the shipping companion over real Native Messaging against the live hub =="
python3 - "$COMPANION" "$WORK/handoff.json" "$WORK/ticket.json" "$HTTPS_BASE" <<'PY'
import base64, json, struct, subprocess, sys, time
binary, handoff_path, ticket_path, https = sys.argv[1:5]
handoff, ticket = json.load(open(handoff_path)), json.load(open(ticket_path))
endpoint = https.replace('https://', 'https://')
process = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE)
def rpc(method, params=None):
    body = json.dumps({'version': 1, 'id': 'e2e-' + 'x' * 20, 'method': method,
                       **({'params': params} if params else {})}).encode()
    process.stdin.write(struct.pack('<I', len(body)) + body); process.stdin.flush()
    length = struct.unpack('<I', process.stdout.read(4))[0]
    return json.loads(process.stdout.read(length))
failures = []
def check(label, reply, expect_ok, expect_error=None, expect_result=None):
    ok = reply.get('ok') is expect_ok
    if expect_error is not None: ok = ok and reply.get('error') == expect_error
    if expect_result is not None:
        ok = ok and all(reply.get('result', {}).get(k) == v for k, v in expect_result.items())
    print(('  PASS  ' if ok else '  FAIL  '), label, '->',
          json.dumps(reply.get('result') or reply.get('error')))
    if not ok: failures.append(label)

try:
    check('hello before any session', rpc('hello'), True,
          expect_result={'call_transport_ready': False, 'media_ready': False, 'call_connected': False})
    connect = rpc('connect', {
        'origin': endpoint, 'quic_port': ticket['quic_port'], 'device_id': ticket['device_id'],
        'session_token': ticket['ticket'], 'identity_certificate_b64': handoff['certificateB64'],
        'identity_pin_b64': handoff['pinB64'],
        'identity_proof_challenge_b64': handoff['proofChallengeB64'],
        'identity_proof_signature_b64': handoff['proofSignatureB64'], 'timeout_ms': 10_000,
    })
    check('connect authenticates a real QUIC/MOQT session', connect, True,
          expect_result={'quic_moq_session_ready': True, 'media_ready': False, 'connected_call': False})
    # The page adopts this pin through its single trust owner before it will carry media, so
    # the companion must always report the identity it accepted — and it must be the pin the
    # page derived from the same certificate, or the page (rightly) refuses the session.
    reported_pin = (connect.get('result') or {}).get('server_identity_pin_b64')
    pin_ok = reported_pin == handoff['pinB64'] and len(reported_pin or '') == 126
    print(('  PASS  ' if pin_ok else '  FAIL  '),
          'the companion reports the pin it authenticated, byte-identical to the page derivation ->',
          'pin matches the certificate-derived pin' if pin_ok else json.dumps(reported_pin))
    if not pin_ok:
        failures.append('reported server identity pin')
    check('hello after connect still refuses to claim media', rpc('hello'), True,
          expect_result={'call_transport_ready': True, 'media_ready': False, 'call_connected': False})
    poll = rpc('poll', {'timeout_ms': 300})
    check('poll returns a bounded, honest batch', poll, True,
          expect_result={'media_ready': False, 'call_connected': False, 'received_objects': 0})
    # A track request for a call that does not exist must be refused by the hub itself,
    # over the live session: that answer is the hub's own authorization code path.
    import uuid
    request = rpc('request_track', {
        'operation': 'publish', 'request_id': 1, 'call_id': str(uuid.uuid4()),
        'membership_epoch': 1, 'track_device_id': ticket['device_id'],
        'media_kind': 'audio', 'track_alias': 1,
    })
    check('request_track opens a MOQT request stream', request, True,
          expect_result={'awaiting_server_authorization': True, 'media_ready': False})
    answer = None
    for _ in range(8):
        batch = rpc('poll', {'timeout_ms': 300}).get('result', {})
        for event in batch.get('events', []):
            if event.get('kind') in ('request_error', 'publish_ok', 'subscribe_ok'):
                answer = event
        if answer: break
    denied = answer is not None and answer.get('kind') == 'request_error'
    print(('  PASS  ' if denied else '  FAIL  '), 'hub authorization answers the track request ->',
          json.dumps(answer))
    if not denied: failures.append('hub track authorization')
    # A second concurrent session is refused while the first is live.
    check('a second session is refused while one is open', rpc('connect', {
        'origin': endpoint, 'quic_port': ticket['quic_port'], 'device_id': ticket['device_id'],
        'session_token': ticket['ticket'], 'identity_certificate_b64': handoff['certificateB64'],
        'identity_pin_b64': handoff['pinB64'],
        'identity_proof_challenge_b64': handoff['proofChallengeB64'],
        'identity_proof_signature_b64': handoff['proofSignatureB64'], 'timeout_ms': 10_000,
    }), False, expect_error='session_already_open')
    check('close drops the session', rpc('close'), True, expect_result={'closed': True})
    # Only an exact, canonical HTTPS origin may ever own a UDP socket.
    check('a non-HTTPS origin is refused before any socket', rpc('connect', {
        'origin': 'http://localhost', 'quic_port': ticket['quic_port'],
        'device_id': ticket['device_id'], 'session_token': ticket['ticket'],
        'identity_certificate_b64': handoff['certificateB64'], 'identity_pin_b64': handoff['pinB64'],
        'identity_proof_challenge_b64': handoff['proofChallengeB64'],
        'identity_proof_signature_b64': handoff['proofSignatureB64'], 'timeout_ms': 10_000,
    }), False, expect_error='invalid_https_origin')
    check('media after close is refused', rpc('send_media_packet', {
        'track_alias': 1, 'group_id': 1, 'object_id': 1,
        'payload_b64': base64.urlsafe_b64encode(b'\\0' * 100).decode().rstrip('='),
    }), False, expect_error='no_quic_moq_session')
finally:
    try: process.stdin.close()
    except Exception: pass
    try: process.wait(timeout=10)
    except subprocess.TimeoutExpired: process.kill()
    stderr = process.stderr.read().decode(errors='replace').strip()
    if stderr: print('  companion stderr:', stderr[:400])
if failures:
    print('FAILED:', ', '.join(failures)); raise SystemExit(1)
print('all live transport checks passed')
PY
