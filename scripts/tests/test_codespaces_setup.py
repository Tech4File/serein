import json
import os
import shutil
import socket
import subprocess
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class CodespacesSetupTests(unittest.TestCase):
    def test_devcontainer_has_web_api_database_tooling_and_private_previews(self):
        config = json.loads((ROOT / ".devcontainer/devcontainer.json").read_text())
        self.assertTrue(any(key.endswith("/docker-in-docker:2") for key in config["features"]))
        self.assertTrue(any(key.endswith("/node:1") for key in config["features"]))
        # 9443 carries the call relay. It must be forwarded and labelled, because starting the
        # relay without exposing its port is exactly the failure this setup had before.
        self.assertEqual(config["forwardPorts"], [5173, 5000, 9443])
        self.assertEqual(config["portsAttributes"]["5173"]["visibility"], "private")
        self.assertEqual(config["portsAttributes"]["5000"]["visibility"], "private")
        self.assertEqual(config["portsAttributes"]["9443"]["visibility"], "private")
        self.assertIn("QUIC", config["portsAttributes"]["9443"]["label"])
        self.assertIn("codespaces-setup.sh", config["postCreateCommand"])
        self.assertIn("1.94.0", config["containerEnv"]["RUST_TOOLCHAIN"])

    def test_start_script_configures_the_call_relay_and_says_so(self):
        start = (ROOT / "start.sh").read_text()
        # The relay needs a listen address *and* TLS material; either one missing means no call.
        self.assertIn("SEREIN_QUIC_LISTEN_ADDR", start)
        self.assertIn("SEREIN_QUIC_TLS_CERT_PEM", start)
        self.assertIn("SEREIN_QUIC_TLS_KEY_PEM", start)
        self.assertIn("scripts/dev_quic_tls.py", start)
        # It must tell the operator the truth, including the UDP forwarding limitation.
        self.assertIn("Call relay: ", start)
        self.assertIn("Codespaces forwards TCP only", start)
        # The TLS material is disposable dev material and never belongs in the repository.
        ignore = (ROOT / ".gitignore").read_text()
        self.assertIn(".devcontainer/tls/", ignore)
        self.assertIn("/docs/", ignore)
        self.assertIn("*.md", ignore)
        self.assertIn("!/README.md", ignore)
        self.assertIn("!/CODESPACES.md", ignore)

    def test_codespaces_start_is_non_destructive_and_guards_external_database(self):
        start = (ROOT / "start.sh").read_text()
        compose = (ROOT / "docker-compose.yml").read_text()
        self.assertIn("SEREIN_ALLOW_EXTERNAL_DEV_DATABASE", start)
        self.assertIn("schema DDL/backfills", start)
        self.assertIn("docker compose up -d postgres", start)
        self.assertFalse(any(line.strip().startswith("docker compose down -v") for line in start.splitlines()))
        self.assertNotIn("docker volume rm", start)
        self.assertIn("serein_pg:/var/lib/postgresql/data", compose)
        self.assertIn("CODESPACE_NAME", start)
        self.assertIn("GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN", start)
        self.assertIn("SEREIN_DEV_API_BASE", start)
        self.assertIn("codespaces-web-server.mjs", start)
        self.assertIn("--bin serein-api", start)
        self.assertIn('default-run = "serein-api"', (ROOT / "backend/Cargo.toml").read_text())
        self.assertIn("Serein Web client health check passed", start)
        self.assertIn("/status.html", start)
        self.assertIn("frontend/web/serein_core.wasm", start)

    def test_web_server_serves_client_and_injects_runtime_api_origin(self):
        if not shutil.which("node"):
            self.skipTest("Node.js is required to exercise the Codespaces static server")
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        env = os.environ.copy()
        env.update({"SEREIN_WEB_LISTEN_HOST": "127.0.0.1", "SEREIN_WEB_PORT": str(port),
                    "SEREIN_DEV_API_BASE": "https://serein-test-5000.app.github.dev"})
        process = subprocess.Popen(["node", str(ROOT / "scripts/codespaces-web-server.mjs")],
                                   cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        base = f"http://127.0.0.1:{port}"
        try:
            last_error = None
            for _ in range(50):
                try:
                    with urllib.request.urlopen(base + "/", timeout=1) as response:
                        self.assertEqual(response.status, 200)
                        self.assertIn("Serein", response.read().decode())
                        self.assertIn("frame-ancestors 'none'", response.headers.get("Content-Security-Policy", ""))
                        self.assertIn("microphone=(self)", response.headers.get("Permissions-Policy", ""))
                    break
                except (OSError, urllib.error.URLError) as error:
                    last_error = error
                    if process.poll() is not None:
                        break
                    time.sleep(0.1)
            else:
                self.fail(f"Codespaces static server did not start: {last_error}")
            if process.poll() is not None:
                self.fail(f"Codespaces static server exited early: {process.stderr.read()}")
            with urllib.request.urlopen(base + "/config.js?v=test", timeout=2) as response:
                config = response.read().decode()
                self.assertIn('apiBase: "https://serein-test-5000.app.github.dev"', config)
                self.assertIn("window.SEREIN_CONFIG", config)
            with urllib.request.urlopen(base + "/status", timeout=2) as response:
                status_page = response.read().decode()
                self.assertEqual(response.status, 200)
                self.assertIn("LIVE SERVICE HEALTH", status_page)
            for resource in ["/status.html", "/app.js"]:
                with urllib.request.urlopen(urllib.request.Request(base + resource, method="HEAD"), timeout=2) as response:
                    self.assertEqual(response.status, 200)
            with self.assertRaises(urllib.error.HTTPError) as error:
                urllib.request.urlopen(urllib.request.Request(base + "/config.js", method="POST"), timeout=2)
            self.assertEqual(error.exception.code, 405)
            with self.assertRaises(urllib.error.HTTPError) as error:
                urllib.request.urlopen(base + "/missing-development-file", timeout=2)
            self.assertEqual(error.exception.code, 404)
        finally:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
            if process.stdout is not None:
                process.stdout.close()
            if process.stderr is not None:
                process.stderr.close()

    def test_readme_development_highlight_and_stable_release_policy(self):
        readme = (ROOT / "README.md").read_text()
        banner = readme.split("\n", 3)[2]
        self.assertIn("<mark>This is still at Development Phase and features are still at implementations</mark>", banner)
        self.assertIn("there are no stable releases yet", readme)
        self.assertIn("version marked `Dev` or `Beta`", readme)
        self.assertIn("Version 1 is complete and all features are implemented and tested", readme)
        self.assertIn("python3 scripts/sync_versions.py", readme)
        self.assertIn("python3 scripts/check_versions.py", readme)
        self.assertIn("python3 scripts/create_source_archive.py", readme)
        self.assertIn("ZIP refresh is a source handoff, not a deployment", readme)

    def test_backend_api_can_run_without_frontend_and_has_own_entrypoint(self):
        start = (ROOT / "backend/start.sh").read_text()
        backend = (ROOT / "backend/src/main.rs").read_text()
        readme = (ROOT / "README.md").read_text()
        self.assertIn("DATABASE_URL is required", start)
        self.assertIn("cargo", start)
        self.assertNotIn("docker compose", start)
        self.assertNotIn("start_web_server", start)
        self.assertIn("health_status(database_ready)", backend)
        self.assertIn("frontend_web_root()", backend)
        self.assertNotIn('include_str!("../../frontend/web/status.html")', backend)
        self.assertIn("independently", readme)
        self.assertIn("The backend exposes its own HTTP API", readme)
        self.assertIn("./backend/start.sh", readme)
        backend_readme = ROOT / "backend/README.md"
        if backend_readme.is_file():
            self.assertIn("not a self-contained source archive", backend_readme.read_text())

    def test_public_docs_describe_codespaces_as_preferred_without_claiming_ci_deployment(self):
        readme = (ROOT / "README.md").read_text()
        docs = (ROOT / "CODESPACES.md").read_text()
        self.assertIn("replaces Replit as the preferred", readme)
        self.assertIn("does not deploy production", readme)
        self.assertIn("separate static server", docs)
        self.assertIn("cannot build/sign/run the iOS app with Xcode", docs)
        self.assertIn("does not establish live QUIC/MOQT reachability", docs)

    def test_ci_and_release_workflows_build_the_native_crates_the_apps_reference(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        release = (ROOT / ".github/workflows/release.yml").read_text()
        adhoc = (ROOT / ".github/workflows/ios-adhoc-test.yml").read_text()
        self.assertIn("cargo test --workspace --locked", ci)
        self.assertIn("crates/serein-call-client/Cargo.toml", ci)
        self.assertIn("scripts/build_native_core.sh android", ci)
        self.assertIn("scripts/build_native_core.sh ios", release)
        self.assertIn("scripts/build_native_core.sh ios", adhoc)
        self.assertIn("ndk;27.2.12479018", release)
        self.assertIn("aarch64-apple-ios-sim,x86_64-apple-ios", release)
        for relative in [
            "scripts/build_native_core.sh",
            "crates/serein-call-client/Cargo.toml",
            "crates/serein-quic-transport/Cargo.toml",
            "apps/android/app/src/main/cpp/CMakeLists.txt",
            "apps/ios/SereinChat.xcodeproj/project.pbxproj",
        ]:
            self.assertTrue((ROOT / relative).is_file(), relative)


if __name__ == "__main__":
    unittest.main()
