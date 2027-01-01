> **Current calling status:** The Web client uses browser-native WebTransport over HTTP/3; the companion workflow described below is historical and is not required. An optional experimental backend WebTransport listener exists, but browser interoperability and live calls are unverified. A forwarded Codespaces HTTPS URL exposes TCP, not direct UDP/QUIC; a separately reachable and correctly configured UDP endpoint is necessary for external browser testing, but is not sufficient proof of a call. The relay is designed to route ciphertext without holding endpoint media keys. Group-wide readiness is incomplete and native release video remains disabled.

# GitHub Codespaces development setup

GitHub Codespaces replaces Replit as Serein's preferred shared development/QA workspace. This setup provides a separate static Web development server, the Rust backend/API, and an isolated PostgreSQL development database. The Web, Android, and iOS clients are independent and each selects its own backend server origin; no client requires another frontend to be running. The backend API can also run by itself without frontend processes or static Web assets. The user handles GitHub pushes and Codespace creation. This setup does not deploy production. The checked-in GitHub Actions workflows are maintained against current source paths, but no hosted Actions run is claimed.

## Development/release labeling

The highlighted status at the top of `README.md` is intentional: this repository is still in development. `Dev` or `Beta` versions indicate unfinished/in-progress work and are not production releases. Use a complete stable release version for production; there are currently no stable releases. Remove or revise the highlighted notice only after Version 1 is complete and all features are implemented and tested. `VERSION` remains the one editable source version; synchronize and check mirrors with `scripts/sync_versions.py` and `scripts/check_versions.py`, then refresh and verify the canonical source ZIP with `scripts/create_source_archive.py`.

## Create the Codespace

1. Push the desired source branch to GitHub yourself, then create a Codespace from that branch using the repository's **Codespaces** menu.
2. The checked-in `.devcontainer/devcontainer.json` selects the Rust devcontainer, Node.js 22, Python 3.12 and Docker-in-Docker. On first creation, `codespaces-setup.sh` installs/ensures Rust 1.94.0 and the `wasm32-unknown-unknown` target, fetches the locked Cargo dependency graph, and builds the WebAssembly core used by the actual browser and several Node tests.
3. Wait for the post-create setup to finish. In the Codespaces terminal, run:

   ```bash
   ./start.sh
   ```

4. Open the forwarded **Serein Web client** port 5173. Port 5000 is API-only: its root shows an API information page and `/healthz` provides JSON. The Web server serves assets and forwards only the API, identity and messaging WebSocket routes to the API over container loopback. The browser uses its own Web origin for these requests, avoiding cross-origin authentication between two private Codespaces forwarded ports. The `5173` and `5000` labels in `.devcontainer/devcontainer.json` are Web and API respectively; check or update any saved port labels in the Codespaces Ports panel if they differ. Stop with Ctrl-C; PostgreSQL and the development identity persist.

No `.env` is required for this isolated development setup. `start.sh` starts a persistent local Compose PostgreSQL instance using the development-only credentials in `docker-compose.yml`; it creates a random server identity in `~/.local/share/serein-dev/server-identity` on first use. It deliberately discards the recovery secret for this **disposable development identity**, so do not use it for production. Back up a production identity and offline recovery key through the documented provisioning procedure instead. Never delete or regenerate an existing identity just to bypass a pin mismatch: clients pin identity and a replacement is a security-relevant change. If the directory is incomplete, startup fails rather than resetting trust. The Codespace filesystem/volume is not guaranteed to survive deletion of the Codespace; back up any valuable test data securely.

The Web server defaults to an empty `apiBase` (same origin) in its runtime `/config.js`. It proxies to `127.0.0.1` at the configured API port, not to a browser-facing localhost address. The API still enforces the exact Web origin for origin-sensitive operations; `start.sh` derives the forwarded origin from `CODESPACE_NAME`, `GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN` and `SEREIN_WEB_PORT`, plus localhost origins. If the domain variable is absent or a custom hostname is used, set `ALLOWED_WEB_ORIGINS` to the actual HTTPS Web origin (no wildcard). `COOKIE_SECURE=true` in Codespaces; plain HTTP local mode defaults to false. For a deliberately separate API, `SEREIN_DEV_API_BASE` can still specify its exact origin; that server must allow the exact Web origin and both forwarded endpoints must be accessible to the browser.

A previously saved Connection setting overrides the new default. If it still points to the old port-5000 URL, use Connection settings to select the **port-5173 Web origin** and save it after its identity check. A changed identity is not automatically trusted: investigate any pin warning rather than clearing pins blindly. Both Codespaces forwarded ports are private by default; changing port visibility can expose development data. Visit `/status` on the Web origin to check API/database and Web readiness separately. The backend `/healthz` does not prove end-to-end browser connectivity.

## Run the backend without Web

The root Codespaces `./start.sh` starts API plus Web for convenience, but the services are independent. To run only the backend, configure a PostgreSQL `DATABASE_URL` and run `./backend/start.sh` from the repository root. It starts only the Rust API on port 8080 by default; it does not start Docker/PostgreSQL or any frontend. The API source package uses local shared crates, so build from the complete workspace checkout rather than copying only the `backend/` directory. A compiled API binary can be deployed separately without frontend processes/assets. Read [`backend/README.md`](backend/README.md) before configuring an existing database: ordinary API startup performs schema initialization/backfills and periodic cleanup writes.

## Database safety and setup

- `./start.sh` starts the existing `postgres` Compose service and waits for readiness. The default database is the local service with the development-only credentials from `docker-compose.yml`; its named volume persists across Codespace restarts.
- The backend's ordinary startup invokes `initialize_schema`, which performs schema DDL and may perform backfills/account/device changes. Unless overridden in backend source, it also starts periodic cleanup tasks that issue DELETE/UPDATE queries. Treat this database as an isolated test database only; never point this development command at production or irreplaceable data.
- If `DATABASE_URL` points to a non-loopback host, `start.sh` refuses to start unless `SEREIN_ALLOW_EXTERNAL_DEV_DATABASE=1` is explicitly set. That override is only for a disposable, authorized test database; startup schema initialization and cleanup can mutate it. Before using a new shared database, inspect the current schema and pending migration requirements, agree on the target, and retain data. No script here drops a database, removes the named volume, or applies numbered SQL migration files automatically.
- Preserve data when stopping: Ctrl-C stops the backend only. `docker compose down` stops containers but retains the named volume. Never add `-v` unless you deliberately intend to erase all local test DB contents. The normal `start.sh` command does not run `docker compose down`.
- The default `MAIL_DELIVERY=disabled` cannot send verification OTP email, so registration/email-verification flows are unavailable by default. To test them, set up a dedicated test-only mail API or SMTP provider in an ignored `.env`; never put credentials in the repository or Codespaces logs. The script validates the minimum required provider settings before startup. Do not use production credentials for QA.
- Call-specific state remains bounded volatile memory only. This development database setup does not authorize persisting invitations, call sessions, media, call keys, transcripts or routing records.

## Run the source gates

From the repository root after post-create setup:

```bash
./scripts/codespaces-check.sh
```

It runs, in order: locked Rust workspace tests; a fresh release WebAssembly build; the complete Node Web suite; Python tooling tests (including Codespaces static server/origin and README status-policy tests); version synchronization/check; shell syntax, Node server syntax and `git diff --check HEAD`; and a locked release API build. The generated `frontend/web/serein_core.wasm` is intentionally ignored by Git and rebuilt from source. A stale local bundle missing the call-media exports must be rebuilt, not accepted by relaxing the checks.

These gates are not a device test. Validate CallKit start/answer, PushKit wake-up and audio activation on iOS, and permission denial, foreground-service timing and picture-in-picture on Android. On all clients, Connected must follow signed mutual audio readiness; a negotiated video profile must not count as decoded video.

For focused development:

```bash
cargo +1.94.0 test --workspace --locked
node --test frontend/web/tests/*.test.cjs
python3 -m unittest discover -s scripts/tests -p 'test_*.py'
python3 scripts/check_versions.py
```

Before handing off any project edits, increment `VERSION`, synchronize/check mirrors (`scripts/sync_versions.py` and `scripts/check_versions.py`), run relevant gates, and regenerate/verify the canonical source ZIP (`scripts/create_source_archive.py`). Do not push from this assistant; the user manages GitHub branch/commit actions.

## Call relay (QUIC/MOQT) in a Codespace (historical native-companion notes)

The browser client uses WebTransport over HTTP/3/QUIC directly; the native companion workflow
below is historical for browser calling. Android and iOS continue to use native Rust QUIC/MOQT.
If the relay listener is not configured, the API still starts, the UI still rings, and
**nothing can connect** — so `start.sh` configures it by default:

```bash
./start.sh
# Call relay: enabled on UDP 9443 (dev CA-signed certificate in .devcontainer/tls)
```

`start.sh` generates a disposable certificate with `scripts/dev_quic_tls.py`
(unless `SEREIN_QUIC_TLS_CERT_PEM`/`SEREIN_QUIC_TLS_KEY_PEM` are already set), exports the dev
CA through `SSL_CERT_FILE` so the companion can verify that certificate without root, exports
`SEREIN_QUIC_LISTEN_ADDR=0.0.0.0:9443`, and forwards port 9443. The certificate directory
`.devcontainer/tls/` is git-ignored; it is development material only and must never be reused
outside a dev workspace.

Check readiness at any time — it names the failing step instead of timing out:

```bash
bash scripts/codespaces-call-check.sh
```

The script reports the local relay status, WebTransport status, module and WASM file presence,
and configuration prerequisites. It does not run the browser modules or prove a browser call.

### Running the real two-account call proof

The live proof needs two provisioned accounts with mutually-added contacts, plus the native
companion. Both scripts are now portable: paths, database URL and API origin come from the
environment, with this workspace's values as defaults.

```bash
# 1. stack + relay
./start.sh &
bash scripts/codespaces-call-check.sh

# 2. build the companion (the client half of the transport)
cargo build --bins

# 3. create two accounts and make them mutual contacts
#    register/login both through the API, then:
python3 scripts/qa/provision_two_accounts.py \
  "$DATABASE_URL" "$DEVCERT_B64" "$PIN_B64" "$CHALLENGE_B64" "$SIGNATURE_B64" \
  /tmp/e2e-accounts.json

# 4. drive four calls end to end
SEREIN_ROOT="$PWD" \
DATABASE_URL="$DATABASE_URL" \
SEREIN_ORIGIN="https://localhost:${SEREIN_WEB_PORT:-5173}" \
node scripts/qa/e2e_live_call.cjs
```

| Variable | Default | What it must be |
| --- | --- | --- |
| `SEREIN_ROOT` | repository root (derived from the script location) | repository root holding `target/` and `frontend/web` |
| `DATABASE_URL` | `postgres://postgres@127.0.0.1:55433/serein` | the stack's PostgreSQL |
| `SEREIN_ORIGIN` | `https://localhost:8080` | the origin the Web client is served from |
| `SEREIN_COMPANION` | `target/debug/serein_call_companion` | built companion binary |

### The UDP constraint, stated plainly

Codespaces forwards **TCP** ports. Port 9443 is forwarded and labelled, which is what the API
and tooling need, but a forwarded TCP port is not an inbound UDP endpoint. QUIC needs UDP, so
without help the relay is reachable from inside the container only.

A separately reachable UDP endpoint may address network reachability, but it cannot implement
browser interoperability or establish browser identity trust by itself. The following native-QUIC tunnel
notes are historical, not current Web setup instructions. Do not install a browser extension
or companion for Web calling. The experimental WebTransport listener and source-level certificate/origin
binding must be configured and verified on a reachable deployment. (Internal design planning notes are not
included in distributable source archives.)

#### Provider comparison

| Provider | Free UDP | Needs inbound port | Notes |
| --- | --- | --- | --- |
| **playit.gg** | yes (plain UDP) | no — the agent dials out | `name.ply.gg:PORT`; free tier 4 ports/2 agents; a clock-skewed machine kills tunnels quietly |
| **Tailscale** | n/a (tailnet) | no | no public endpoint at all; both machines join the tailnet; `funnel`/`serve` cannot carry UDP |
| **socat on a VM you own** | n/a | yes (UDP + firewall rule) | full control, no third party in the data path |
| none | — | — | in-container calls only |

#### Traps worth knowing before debugging anything else

- **The relay certificate must name the origin hostname.** Clients verify the certificate
  against the HTTPS origin they reached, not the tunnel. Use
  `python3 scripts/dev_quic_tls.py --out .devcontainer/tls --san <origin-host>`. Getting this
  wrong looks exactly like a broken tunnel.
- **The companion needs the development CA.** `start.sh` exports `SSL_CERT_FILE` for you; on a
  second machine do it by hand, or the handshake fails with `quic_moq_session_rejected`.
- **`SEREIN_QUIC_PUBLIC_ENDPOINT` needs `host:port`.** Providers republish a *different port*
  (`41234`, not `9443`), so the host-only variable is not enough for them.
- **An invalid value fails ticket issuance** with `503 call relay endpoint is misconfigured`
  rather than handing out a destination nobody can reach.
- **A tunnel you stopped still looks configured.** Check the listener (`ss -lun | grep <port>`)
  before believing a passing run.

Detailed internal UDP tunneling notes are excluded from public/distributable source archives
because this repository ignores `*.md` except `README.md` and this file.

### Proving the tunnel actually carries the call

The live proof asserts which endpoint the companion dialled, so a run where the relay happens to
sit on the origin host cannot be mistaken for a tunnel run:

```bash
E2E_DEBUG=1 node scripts/qa/e2e_live_call.cjs
# .. ticket advertised 127.0.0.1:41234; tunnelled=true; companion relay_endpoint=127.0.0.1:41234
# PASS  the companion dialled the relay endpoint the ticket advertised, not the origin
```

Verified in this workspace with `socat` publishing the relay on another port: 19/19 checks,
including audio decoding and the signed end, while every datagram crossed the forwarder. Take
the forwarder away and the same run fails at `connect refused: quic_socket_io_failed` — the
tunnel is load-bearing, not decorative.

## What this setup does not prove

- This is a development workspace, not a production deployment. Workflow source paths and required native build steps are cross-checked, but no hosted GitHub Actions execution or release signing result is claimed.
- Passing local gates does not prove the hosted Actions workflows or release signing pass.
- Linux Codespaces cannot build/sign/run the iOS app with Xcode. Android SDK/emulator/device QA is not provisioned by this initial Codespaces configuration; use the checked-in Android CI/mobile workflows and physical-device testing, and verify hosted run results separately.
- Do not assume an HTTPS Codespaces preview exposes inbound UDP/QUIC. It is useful for the Web/API and PostgreSQL workflows, but it does not establish live QUIC/MOQT reachability or calling readiness across machines. Loopback protocol tests remain distinct from real cross-client calls; `scripts/codespaces-call-check.sh` proves the relay is wired, not that a remote peer can reach it.
- A UDP tunnel was proven here with a local forwarder publishing the relay on a different host and port. A third-party provider (playit.gg, Tailscale) in front of a Codespace has **not** been run in this workspace: it needs an account and an outbound agent, neither of which exists here. Its configuration is documented and its failure mode is identical to the forwarder's, but it is not the same as having seen it work.
- No mail provider is configured by this setup. No database migration is automatically executed from `backend/migrations/`.
