import http.server
import json
import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"status":"ready", "call_relay": {"enabled":True,
            "listen_addr":"0.0.0.0:9443", "webtransport":"unavailable_not_implemented"}}).encode()
        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *args): pass

@unittest.skipIf(os.name == "nt", "Requires a POSIX shell and executable fixtures; run in Linux CI or WSL")
class CallDiagnosticTests(unittest.TestCase):
    def test_running_relay_is_not_mistaken_for_browser_readiness(self):
        server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        t = threading.Thread(target=server.serve_forever, daemon=True); t.start()
        try:
            env = {**os.environ, 'CODESPACE_NAME':'test', 'SEREIN_QUIC_PUBLIC_ENDPOINT':'relay.example:1234'}
            result = subprocess.run(['bash', 'scripts/codespaces-call-check.sh', str(server.server_port)],
                cwd=ROOT, env=env, text=True, capture_output=True, timeout=20)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('running API reports WebTransport=unavailable_not_implemented', result.stdout)
            self.assertIn('external reachability have not been verified', result.stdout)
            self.assertNotIn('native companion is not built', result.stdout)
        finally:
            server.shutdown(); server.server_close(); t.join()

    def test_udp_check_and_invalid_ports_are_honest(self):
        env = {**os.environ, 'SEREIN_QUIC_LISTEN_ADDR':'0.0.0.0:9443', 'SEREIN_QUIC_PUBLIC_ENDPOINT':'relay.example:1234'}
        result = subprocess.run(['bash', 'scripts/udp-tunnel.sh', '--check'], cwd=ROOT, env=env, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn('not a reachability test', result.stdout)
        self.assertIn('does not implement WebTransport', result.stdout)
        result = subprocess.run(['bash', 'scripts/udp-tunnel.sh', '--port', '70000', '--check'], cwd=ROOT, env=env, text=True, capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn('Invalid UDP port', result.stderr)

    def test_playit_guidance_uses_separate_shell_and_no_companion(self):
        with tempfile.TemporaryDirectory() as td:
            executable = Path(td) / 'playit'; executable.write_text('#!/bin/sh\nexit 0\n'); executable.chmod(0o755)
            env = {**os.environ, 'PATH': td + os.pathsep + os.environ['PATH'], 'SEREIN_QUIC_LISTEN_ADDR':'0.0.0.0:9443'}
            result = subprocess.run(['bash', 'scripts/udp-tunnel.sh', '--provider', 'playit'], cwd=ROOT, env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0)
            self.assertIn('Environment variables are not shared', result.stdout)
            self.assertIn('will not make Web calls work', result.stdout)
            self.assertNotIn('companion', result.stdout)

if __name__ == '__main__': unittest.main()
