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

This Codespaces launcher starts the existing persistent Compose PostgreSQL, the Rust API on private forwarded port **5000**, the QUIC/MOQT call relay on forwarded **UDP 9443** with a disposable development certificate, waits for `/healthz`, and starts a separate static Web development server on port **5173**. Open the **Web client** forwarded port. The startup banner states whether the relay came up; `bash scripts/codespaces-call-check.sh` checks local relay, certificate and Web call module prerequisites, and reports that WebTransport calling is not implemented, and `/healthz` reports a `call_relay` block so "the API is up" is never mistaken for "calls work". Codespaces forwards TCP ports only, so on its own the UDP relay is reachable from inside the container only. A UDP-reachable endpoint is one necessary prerequisite for a future QUIC browser call, but it does not implement the missing HTTP/3/WebTransport server or prove browser certificate and origin trust; see `CODESPACES.md`. The static server injects the API origin into runtime `/config.js`; it does not alter tracked client configuration. No Android/iOS client is started by this command. Stop with Ctrl-C; the PostgreSQL named volume remains. Never use `docker compose down -v` unless intentionally erasing local test data.

See [`CODESPACES.md`](CODESPACES.md) for exact configuration, database side effects, test gates, mail setup, and environment limitations. The Codespaces API and Web processes are separate so either can be run alone; the API does not need the Web process. The local API-only runner is `./backend/start.sh` and assumes a configured PostgreSQL server.

## Selecting a server from each client

- **Web:** keep `frontend/web/config.js` `apiBase` empty for same-origin hosting, or configure a build/deployment-specific API origin. Users may choose and verify another HTTPS origin through Connection settings. When the UI and API are on different origins, allow the exact Web origin in backend `ALLOWED_WEB_ORIGINS`; avoid wildcards. The browser checks the selected server identity before authenticated use.
- **Android and iOS:** each app has its own Connection settings. Enter the backend HTTPS origin, check its health/server identity, then save it. Each app stores its own selected origin and session; neither needs Web or the other mobile app.
- **Host choices:** clients can be served from different sites or app stores while using the same backend. A user may use just one client, or the backend can serve only API traffic. No client-to-client URL or process dependency is intended.

## Current feature status

- **Messaging:** Web, Android, and iOS source has account/contact/device flows, per-recipient-device ciphertext, and two app-layer encryption layers with client-side key checks/pinning. This remains development software: the messaging protocol uses static device ECDH keys rather than the experimental ratchet, first-use pinning is not independent identity authentication, and cross-platform runtime/security review remains incomplete.
- **Files/backups:** encrypted transfer and backup paths exist in source with per-device envelope and size/expiry bounds. Native transfer and live end-to-end delivery remain unverified; backup service key material is server-held and is not client-only encryption. See the dedicated protocol docs for limits.
- **Calling:** Under active development and **not a verified live cross-platform feature**. The browser client uses browser-native WebTransport over QUIC/HTTP/3, without a browser extension or companion; live deployments and cross-platform interoperability remain unverified. Android and iOS retain the first-party Rust QUIC/MOQT path. Call media defaults to suite `2` (`v2_aes256gcm_chacha20poly1305`: Layer 1 `AES-256-GCM` + Layer 2 `ChaCha20-Poly1305` inside shared Rust `serein-core` across Web/WASM, Android, and iOS; requires resolving `Cargo.lock` and rebuilding `serein_core.wasm` and native cores in a toolchain environment). Legacy suite `1` (`legacy_v1_dual_aes256gcm`) remains strictly for explicit v1 compatibility and fails closed on cross-suite frame mismatches. Existing signed endpoint setup and two-layer encryption code must run and verify on both endpoints before any media or Connected claim; it is not a substitute for a working transport. The project reuses the repository's existing QUIC, TLS, async-runtime, serialization, and crypto dependencies; no new third-party calling dependency is intended. WebRTC and alternate call relays are prohibited and absent. WebSocket is used by existing **messaging**, not as a call transport. Video, group media, live push ringing, native SDK builds and real cross-client interoperability are not established. See `CODESPACES.md`; a UDP-reachable endpoint and browser-trusted identity are still required. (Internal design planning documents are excluded from distributable source archives.)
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

Before handoff, verify ZIP CRC/integrity, exact eligible source paths and content hashes, embedded version, secret/data/build/cache exclusions, and a single `serein/` root. Keep the canonical file at `serein-source.zip`; it is a source handoff, not a deployment. Never include `.env`, credentials, local database/user data, generated build/cache output, or private local agent directories. Follow the repository version/archive scripts above for every bump and archive refresh. The user manages GitHub push and Codespace creation.

## Security notes

- Backend TLS certificates and private keys stay on the server/reverse proxy. Clients use normal platform/browser HTTPS validation and the app's Serein server-identity checks. Do not embed server private keys or build secrets in clients.
- Browser CORS/Origin checks are not proof that a request came from an official client. Every API remains subject to authentication, authorization, validation, rate/resource controls, and privacy review.
- Server-hosted applications and databases may retain operational/network metadata outside Serein's own call-state policy. Do not promise zero metadata or perfect availability.
- Current message encryption is not independently reviewed and does not provide forward secrecy. The experimental shared Rust ratchet is not a substitute until authenticated and integrated into each app's message flow.

## Repository map

- `backend/` — Rust API crate, service start wrapper, database access, auth and relay services. Build from the repository workspace because it uses `crates/` path dependencies.
- `crates/serein-core/` — Rust shared domain/protocol/crypto implementation with C/WASM/JNI/Swift integration surfaces; clients are separate applications and adopt only features actually wired to their binding.
- `crates/serein-quic-core/`, `crates/serein-quic-transport/`, `crates/serein-call-client/` — first-party transport/call components. These are source implementation, not a claim of audited standards interoperability.
- `frontend/web/` — independent static browser client and in-progress browser-native WebTransport adapter.
- `apps/android/`, `apps/ios/` — independent native apps, each with its own API-origin configuration and platform storage/media lifecycle.
- `.devcontainer/`, `start.sh`, `CODESPACES.md` — Codespaces development setup (PostgreSQL + API + separate Web server).
- `docs/` — protocol, implementation, testing, threat-model, and platform notes. Some files are historical snapshots; check this README and the latest implementation status before relying on older claims.
