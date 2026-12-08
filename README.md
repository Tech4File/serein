# Serein — cross-platform account, messaging, and device clients

> 🟡 **Development status — <mark>This is still at Development Phase and features are still at implementations</mark>**
> **Note:** A version marked `Dev` or `Beta` identifies development/testing work, not a production release; there are no stable releases yet. Use only a complete stable release for production. Keep this notice until Version 1 is complete and all features are implemented and tested; only then remove or revise it.

## Project layout and independent deployment

Serein is a backend/API service plus three separate clients: Web, Android, and iOS. The clients are not linked to one another: each can be built, hosted, installed, updated, or omitted independently. Removing or not running one client does not make the backend or either other client depend on it. There is no cross-client frontend URL coupling.

Each client connects to a **server origin** (the HTTPS URL of a Serein backend deployment). Web defaults to the same origin as the page and lets the user select another server in Connection settings; the selected origin is stored in that browser profile. Android and iOS provide their own server-connection settings and store their own selected origin. Native clients do not depend on the Web client, and Web does not depend on either mobile client. The clients still make authenticated API requests to the selected backend; “independent” means they do not call or require one another, not that they operate without a server.

The backend exposes its own HTTP API, `/healthz`, `/status`, security-capability endpoint, authentication/session handling, and WebSocket **messaging** service. It can run with no Web/Android/iOS process or frontend assets. Its `healthz` readiness depends on the API/database; the optional Web assets are reported separately and do not make an API-only service unhealthy. The backend may serve the static Web files when present, but that is optional. Browser cross-origin use requires the backend's `ALLOWED_WEB_ORIGINS` to list the exact Web page origin and HTTPS cookies; native clients use their own HTTPS API connection and do not require a browser Origin allowlist entry.

**Source/build distinction:** `backend/` is the service crate and has its own `start.sh`, but its Rust package uses shared local crates under `crates/` and the workspace version/lockfile. Build from the repository/workspace checkout; do not copy only `backend/` and expect its path dependencies to exist. A compiled API binary can be deployed independently with PostgreSQL and its runtime configuration; no frontend client process is required. `SEREIN_WEB_ROOT` optionally identifies static Web assets. If omitted, the API may serve the Web directory in the source checkout; missing assets do not disable API routes. The built-in `/status` page has no frontend-file build dependency.

### Backend-only local run

From the repository root:

```bash
# Configure DATABASE_URL and other server-only settings in an ignored .env first.
./backend/start.sh
```

The wrapper sources a shell-compatible repository-root `.env`, requires a PostgreSQL `DATABASE_URL`, validates its URL shape, defaults to `0.0.0.0:8080`, keeps secure cookies enabled, and starts only the API (`cargo run --manifest-path backend/Cargo.toml -p serein-api`). It does **not** start PostgreSQL, a Web server, or any client. Use an already provisioned authorized database. Normal API startup calls `initialize_schema` and starts cleanup jobs; it can mutate schema and rows. Do not point it at production or irreplaceable data without reviewing startup effects and migration state.

For a separately hosted browser client, configure the exact origin(s), for example:

```bash
ALLOWED_WEB_ORIGINS='https://chat.example.org' \
DATABASE_URL='postgres://USER:PASSWORD@DB_HOST:5432/serein' \
./backend/start.sh
```

Use HTTPS at the public edge, keep `COOKIE_SECURE=true`, and put database/mail credentials only in the backend's secret environment. Do not put credentials in client config. The server validates browser origins as defense in depth; Origin/CORS is not client attestation. Native clients connect directly to the same chosen backend origin over HTTPS and do not need the Web site to be running.

### Full local stack

GitHub Codespaces replaces Replit as the preferred development/testing workspace. This local setup does not deploy production. The user handles GitHub pushes and Codespace creation. After `.devcontainer` setup, run from the repository root:

```bash
./start.sh
```

This Codespaces launcher starts the existing persistent Compose PostgreSQL, the Rust API on private forwarded port **5000**, the QUIC/MOQT call relay on forwarded **UDP 9443** with a disposable development certificate, waits for `/healthz`, and starts a separate static Web development server on port **5173**. Open the **Web client** forwarded port. The startup banner states whether the relay came up; `bash scripts/codespaces-call-check.sh` checks the relay, its certificate, the native companion and the Web call modules one by one, and `/healthz` reports a `call_relay` block so "the API is up" is never mistaken for "calls work". Codespaces forwards TCP ports only, so on its own the UDP relay is reachable from inside the container only. A UDP tunnel fixes that: set `SEREIN_QUIC_PUBLIC_ENDPOINT=<host>:<port>` and every call ticket tells clients to dial the tunnel while still verifying the certificate against the HTTPS origin — `CODESPACES.md` has the provider comparison, the traps and the runbook, `scripts/udp-tunnel.sh --check` reports what this machine has, and the anchor-tier detail (with what was measured) ships in the source archive as `docs/UDP_TUNNELING.md`. The static server injects the API origin into runtime `/config.js`; it does not alter tracked client configuration. No Android/iOS client is started by this command. Stop with Ctrl-C; the PostgreSQL named volume remains. Never use `docker compose down -v` unless intentionally erasing local test data.

See [`CODESPACES.md`](CODESPACES.md) for exact configuration, database side effects, test gates, mail setup, and environment limitations. The Codespaces API and Web processes are separate so either can be run alone; the API does not need the Web process. The local API-only runner is `./backend/start.sh` and assumes a configured PostgreSQL server.

## Selecting a server from each client

- **Web:** keep `frontend/web/config.js` `apiBase` empty for same-origin hosting, or configure a build/deployment-specific API origin. Users may choose and verify another HTTPS origin through Connection settings. When the UI and API are on different origins, allow the exact Web origin in backend `ALLOWED_WEB_ORIGINS`; avoid wildcards. The browser checks the selected server identity before authenticated use.
- **Android and iOS:** each app has its own Connection settings. Enter the backend HTTPS origin, check its health/server identity, then save it. Each app stores its own selected origin and session; neither needs Web or the other mobile app.
- **Host choices:** clients can be served from different sites or app stores while using the same backend. A user may use just one client, or the backend can serve only API traffic. No client-to-client URL or process dependency is intended.

## Current feature status

- **Messaging:** Web, Android, and iOS source has account/contact/device flows, per-recipient-device ciphertext, and two app-layer encryption layers with client-side key checks/pinning. This remains development software: the messaging protocol uses static device ECDH keys rather than the experimental ratchet, first-use pinning is not independent identity authentication, and cross-platform runtime/security review remains incomplete.
- **Files/backups:** encrypted transfer and backup paths exist in source with per-device envelope and size/expiry bounds. Native transfer and live end-to-end delivery remain unverified; backup service key material is server-held and is not client-only encryption. See the dedicated protocol docs for limits.
- **Calling:** Calling is in incremental implementation; it is **not complete as a verified live cross-platform feature**. Source includes a first-party QUIC/TLS listener, MOQT control/data handling, bounded volatile call state, signed endpoint setup, a Web companion bridge plus audio path, Android Opus capture/playback held by a microphone-typed foreground service, and the matching iOS invitation, capture, and playback controllers. It reuses the repository's existing QUIC, TLS, async-runtime, serialization, and crypto dependencies; no new third-party calling dependency is intended. WebRTC and alternate call relays are prohibited and absent. All three clients follow one lifecycle: `Calling…`/`Ringing…` appear only after real hub authorization and delivery, ringing expires after two minutes, setup gets sixty seconds after the answer, `Connected` requires pinned device identity, the membership epoch, both E2EE layers, a published frame and an authenticated inbound frame, and an explicit end stops capture, zeroizes call keys, and updates every device. Video, group media, push/background ringing, and cross-client interoperability are unverified; those controls stay disabled rather than simulated. The server can now decide and send a call wake-up through APNs and FCM (signed requests, 18-byte nonce-only payload, single-use claim, provider credentials read from the environment), but no push has been delivered from here and neither mobile app can receive one yet: iOS has no PushKit registry and Android has no Firebase SDK in the build. Do not read "the server sends a push" as "a locked phone rings". The Web browser uses a separately installed first-party native companion that owns QUIC/MOQT; the browser does not use WebTransport, WebRTC, WebSocket, P2P, HTTP media, or another relay as a call fallback. An opt-in experimental browser audio path is available for readiness checks, but it is not a completed calling feature: no live two-device call has been observed on any platform, and no live two-device call has been observed by a human on any platform, so it is not evidence of cross-client call support; the automated proof (`scripts/qa/e2e_live_call.cjs`, 19 checks, including one that asserts the client dialled the relay endpoint the ticket advertised) is the strongest evidence that exists. Keep `Connected` gated on authenticated session/setup, both endpoint key confirmations, and actual bidirectional media readiness. Do not infer readiness from a ticket, control acknowledgement, or source-level test.
- **Call data:** call runtime state and encrypted media routing must remain bounded and volatile. Existing account/device authorization lookups may be read-only; do not persist call invitations, call records, media, ephemeral/final call keys, transcripts, routes, or call-specific logs.
- **Email:** `MAIL_DELIVERY=disabled` is the default and prevents registration OTP delivery until a dedicated test provider is configured.

The server's `/api/v1/security/capabilities` and `/status` report source implementation status, not successful builds, deployment, security review, or end-to-end behavior. Existing HTTP call routes remain fail-closed; call signaling/media must use the approved QUIC/MOQT path only.

## Build and test

Use the workspace Rust toolchain (currently Rust **1.94.0**), Node.js 22, Python 3, and Docker for the full Codespaces workflow.

```bash
# Rust/backend/shared crates
cargo +1.94.0 test --workspace --locked
cargo +1.94.0 build --release --locked -p serein-api

# Web suite and developer scripts
node --test frontend/web/tests/*.test.cjs
python3 -m unittest discover -s scripts/tests -p 'test_*.py'

# Source gate in configured Codespaces
./scripts/codespaces-check.sh
```

The `scripts/codespaces-check.sh` gate also rebuilds the ignored WebAssembly core and validates project versions/syntax. Linux Codespaces cannot build/sign iOS with Xcode; Android SDK/emulator setup and physical-device QA are separate. A green local source suite does not establish hosted CI success, live PostgreSQL behavior, cross-origin browser cookies, QUIC/UDP reachability, or call interoperability. Previously reported GitHub Actions failures are a separate deferred task and are not addressed here.

## Version, release labels, and canonical source ZIP

`VERSION` is the single editable application-version source. For an upgrade, increment `VERSION` only, then run:

```bash
python3 scripts/sync_versions.py
python3 scripts/check_versions.py
```

These update/check Cargo, Web, Android, and iOS version mirrors; do not overwrite unrelated lockfile state. Development work uses a `-dev` suffix; `-beta` also means development/testing. There are no stable releases yet. Only a complete stable release is for production. Keep the development notice at the top until Version 1 is complete and every feature is implemented and tested.

After source changes and applicable tests, refresh the one canonical source archive in place. The ZIP refresh is a source handoff, not a deployment:

```bash
python3 scripts/create_source_archive.py
python3 scripts/create_source_archive.py --check     # 0 = contents match this tree, 3 = stale
python3 scripts/create_source_archive.py --verify
python3 scripts/create_source_archive.py --stamp --write-stamp   # ARCHIVE_STAMP.txt beside the ZIP
```

The archive is built last in every batch, so its own file timestamp always trails newer edits; use
`--check` (contents vs. tree) rather than the ZIP's date to decide whether a hand-off is current.

Before handoff, verify ZIP CRC/integrity, exact eligible source paths and content hashes, embedded version, secret/data/build/cache exclusions, and a single `serein/` root. Keep the canonical file at `serein-source.zip`; it is a source handoff, not a deployment. Never include `.env`, credentials, local database/user data, generated build/cache output, or `/home/user/agent`. See `/home/user/agent/AGENT.md` for the mandatory local version/archive protocol. The user manages GitHub push and Codespace creation.

## Security notes

- Backend TLS certificates and private keys stay on the server/reverse proxy. Clients use normal platform/browser HTTPS validation and the app's Serein server-identity checks. Do not embed server private keys or build secrets in clients.
- Browser CORS/Origin checks are not proof that a request came from an official client. Every API remains subject to authentication, authorization, validation, rate/resource controls, and privacy review.
- Server-hosted applications and databases may retain operational/network metadata outside Serein's own call-state policy. Do not promise zero metadata or perfect availability.
- Current message encryption is not independently reviewed and does not provide forward secrecy. The experimental shared Rust ratchet is not a substitute until authenticated and integrated into each app's message flow.

## Repository map

- `backend/` — Rust API crate, service start wrapper, database access, auth and relay services. Build from the repository workspace because it uses `crates/` path dependencies.
- `crates/serein-core/` — Rust shared domain/protocol/crypto implementation with C/WASM/JNI/Swift integration surfaces; clients are separate applications and adopt only features actually wired to their binding.
- `crates/serein-quic-core/`, `crates/serein-quic-transport/`, `crates/serein-call-client/` — first-party transport/call components. These are source implementation, not a claim of audited standards interoperability.
- `frontend/web/` — independent static browser client and its first-party local companion bridge.
- `apps/android/`, `apps/ios/` — independent native apps, each with its own API-origin configuration and platform storage/media lifecycle.
- `.devcontainer/`, `start.sh`, `CODESPACES.md` — Codespaces development setup (PostgreSQL + API + separate Web server).
- `docs/` — protocol, implementation, testing, threat-model, and platform notes. Some files are historical snapshots; check this README and the latest implementation status before relying on older claims.
