# Development Plan — Personal Yahoo Mail MCP Server on Google Cloud Run

This development plan translates [Personal Yahoo Mail MCP Server on Google Cloud Run — Architecture & Security Guide.md](./Personal%20Yahoo%20Mail%20MCP%20Server%20on%20Google%20Cloud%20Run%20%E2%80%94%20Architecture%20%26%20Security%20Guide.md) into a phased, security-hardened implementation roadmap.

---

## 1. Objective & Architecture Summary

Build, test, and deploy a personal Yahoo Mail Model Context Protocol (MCP) server on Google Cloud Run with strict least-privilege isolation and read-only defaults:

* **Base MCP Server**: [`Wh1isper/mcp-email-server`](https://github.com/Wh1isper/mcp-email-server) (Python / FastMCP, BSD-3-Clause, multi-arch Docker image `ghcr.io/wh1isper/mcp-email-server`) running native **Streamable HTTP** (`/mcp`) rather than `stdio` (unsupported on Cloud Run) or deprecated `sse`.
* **Yahoo Mail & AT&T Mail Connectivity**: Standard Yahoo accounts (`@yahoo.com`) use `MCP_EMAIL_SERVER_IMAP_HOST=imap.mail.yahoo.com` (port `993`, implicit TLS) with a 16-character **Yahoo App Password** (requires 2-step verification). AT&T / Currently.com Yahoo-hosted accounts (`@att.net`, `@sbcglobal.net`, `@bellsouth.net`) use `MCP_EMAIL_SERVER_IMAP_HOST=imap.mail.att.net` (port `993`, implicit TLS) with a 16-character **AT&T Secure Mail Key**. Yahoo OAuth2 (`XOAUTH2`/`OAUTHBEARER`) is intentionally avoided because it requires a formal Yahoo Mail Products Commercial Access Agreement. SMTP is omitted by default.
* **Cloud Run Runtime**:
  * Region: `us-west1`.
  * Scaling & Sessions: `--min-instances=0` (scale-to-zero free-tier friendly) and `--max-instances=1` (prevents multi-instance stateful MCP session `404` errors, optionally paired with `stateless_http=True` if supported upstream).
  * Timeout: `--timeout=3600` (60 minutes max for long-lived streaming connections).
  * Container contract: listens on `0.0.0.0:$PORT` (default `8080`), `ENV PYTHONUNBUFFERED=1`, non-root user, pinned base image tag + immutable `@sha256` digest.
* **Secrets & Blast-Radius Isolation**:
  * Dedicated personal GCP project (isolated from commercial workloads).
  * Dedicated service account `yahoo-mcp-sa` (never the default Compute Engine service account) with per-secret `roles/secretmanager.secretAccessor` bindings in Google Cloud Secret Manager injected via `--set-secrets`.
  * Local development/test secrets stored strictly outside this public repo under `~/.secrets/yahoo-mail-mcp/`.
* **Read-Only Mail Safeguards**:
  * Omit `MCP_EMAIL_SERVER_SMTP_HOST`.
  * Set `MCP_EMAIL_SERVER_ALLOWED_MUTATIONS=""` and `MCP_EMAIL_SERVER_ALLOWED_RECIPIENTS=""` (blocks `draft`, `organize`, `delete`, `send`, `append`, and implicit mark-as-read).
  * Disable attachments: `MCP_EMAIL_SERVER_ENABLE_ATTACHMENT_DOWNLOAD=false` and `MCP_EMAIL_SERVER_ENABLE_ATTACHMENT_CONTENT=false`.
  * Enable DNS rebinding protection (`MCP_ENABLE_DNS_REBINDING_PROTECTION=true`, explicit `MCP_ALLOWED_HOSTS` / `MCP_ALLOWED_ORIGINS`).
  * Treat all email subjects, bodies, and headers as untrusted data (prompt-injection defense).

---

## 2. Key Architecture Decision Gate: Authentication Mode (Tier 1 vs. Tier 3)

Before implementing Phase 2/4 deployment configuration, select the target access mode based on the MCP client:

| Mode | Cloud Run IAM | App-Layer Auth | Client Connection Path | Best For |
| :--- | :--- | :--- | :--- | :--- |
| **Mode A — Tier 1 (Private IAM + Local Proxy)** | `--no-allow-unauthenticated` (`roles/run.invoker` required before container runs) | None needed (direct `mcp-email-server` on `0.0.0.0:$PORT`) | Client -> `http://localhost:3000/mcp` -> `gcloud run services proxy` -> Cloud Run | Local desktop/CLI MCP clients; strongest perimeter, zero custom auth code |
| **Mode B — Tier 3 (Public Ingress + Bearer Token Proxy) — SELECTED** | `--allow-unauthenticated` (Cloud Run IAM bypassed for direct HTTPS access) | In-container Starlette/Uvicorn/httpx proxy (`src/auth_proxy.py`) enforcing fail-closed per-agent `MCP_BEARER_TOKENS` JSON (`{"agent_name":"<>=32-char-token>"}`) via constant-time `hmac.compare_digest` across all agents, forwarding to loopback `127.0.0.1:9557` | Remote AI agent (vaulted static Bearer token) -> HTTPS `*.run.app/mcp` -> `auth_proxy.py` -> `127.0.0.1:9557` | Remote hosted AI agents unable to run `gcloud` proxy or mint Google OIDC tokens |

> [!NOTE]
> **Implemented Contract (Phase 1 & 2)**:
> - **Selected Mode**: **Mode B (Tier 3)** with **per-agent named Bearer tokens** via `MCP_BEARER_TOKENS` JSON (`agent_name` matching `^[a-zA-Z0-9._-]{1,64}$`, token `>= 32` chars without leading/trailing whitespace, no duplicate tokens).
> - **Pinned Upstream Base Image**: `ghcr.io/wh1isper/mcp-email-server:1.17.0@sha256:3ffd7658d976ee2c70e7b090dccee607aa062b72164cba91ab8e9513a2331fef` (`mcp-email-server==1.17.0`, Python `3.13.18` in `/app/.venv`, `USER nobody` with `HOME=/tmp`).
> - **Session Behavior**: Upstream `mcp-email-server==1.17.0` hardcodes `stateless_http=False` (not configurable via CLI/env), so `--max-instances=1` is mandatory on Cloud Run.

> [!WARNING]
> **Authorization Header Collision Pitfall**: Cloud Run IAM (`--no-allow-unauthenticated`, including Tier 2 OIDC ID tokens) consumes `Authorization: Bearer <OIDC_TOKEN>`. **Do NOT** deploy Mode B's `Authorization`-checking `auth_proxy.py` behind `--no-allow-unauthenticated`, because the Cloud Run OIDC Bearer token and static `MCP_BEARER_TOKEN` collide on the same HTTP header (unless Mode B is adapted to read a separate custom header such as `X-MCP-API-Key`). Recommended path: choose Mode A or Mode B explicitly before Phase 4 (or validate Mode A first, then switch to Mode B when connecting direct remote AI agents).

---

## 3. Target Repository Layout

```text
Personal-Yahoo-Mail-MCP-Server/
├── .dockerignore
├── .env.example                         # Placeholder-only env var template (zero real secrets)
├── .github/
│   └── workflows/
│       └── ci.yml                       # Lint, pytest unit tests, Docker build check, secret scanning
├── .gitignore
├── DEVELOPMENT_PLAN.md
├── Dockerfile                           # Pinned upstream image digest, non-root user
├── Personal Yahoo Mail MCP Server on Google Cloud Run — Architecture & Security Guide.md
├── README.md
├── docker/
│   └── start.sh                         # Loopback launch, readiness wait, child supervision, SIGTERM
├── docker-compose.local.yml             # Optional local test harness referencing ~/.secrets/yahoo-mail-mcp/.env
├── src/
│   └── auth_proxy.py                    # Tier 3 fail-closed streaming ASGI proxy
└── tests/
    ├── test_auth_proxy.py               # Unit tests for auth, fail-closed startup, streaming & cleanup
    └── test_mcp_integration.py          # Read-only IMAP & tool guardrail integration checks
```

> [!NOTE]
> When using `docker-compose.local.yml`, never run bare `docker compose config` without `--no-env-resolution` (per Section 6 local secrets hygiene).

---

## 4. Phased Development Plan

### Phase 0 — Repository Bootstrap & Secret Hygiene
**Goal**: Establish a clean public repository, secret-safe defaults, and automated hygiene checks.

1. Initialize the public GitHub repository (`Personal-Yahoo-Mail-MCP-Server`) with `.gitignore`, `.dockerignore`, `README.md`, and this `DEVELOPMENT_PLAN.md`.
2. Add `.env.example` containing only empty/placeholder variable names (`MCP_EMAIL_SERVER_IMAP_HOST=imap.mail.yahoo.com`, `MCP_EMAIL_SERVER_IMAP_PORT=993`, etc.)—never real credentials or example tokens that resemble real secrets.
3. Prepare local out-of-repo secret storage at `~/.secrets/yahoo-mail-mcp/` (outside the git working tree).
4. Add `.github/workflows/ci.yml` to run Python linting (`ruff`), `auth_proxy.py` unit tests (`pytest`), container image build verification, and secret scanning (e.g., `gitleaks` or equivalent) on every push/PR.

**Exit Criteria**: Public repo active on `main`; CI passes; zero secrets or `.env` files tracked.

---

### Phase 1 — Upstream Image Inspection & Contract Verification
**Goal**: Pin an immutable upstream base image and verify every container, CLI, and environment-variable assumption before writing application or Docker code.

1. Pull `ghcr.io/wh1isper/mcp-email-server` and resolve a specific release version tag plus its immutable `@sha256:...` digest (Section 6 requires digest pinning rather than floating `:latest` in production).
2. Inspect the image internals (`docker image inspect`, `docker run --rm --entrypoint ...`):
   * Locate the exact Python executable and `uv` virtual environment path inside the container.
   * Check the default user/UID and verify whether `$HOME` (and any `uv`/cache directories) are writable when running as `USER nobody` (or use a dedicated writable `HOME=/tmp` / upstream non-root user).
   * Run `mcp-email-server --help` and `mcp-email-server streamable-http --help` to confirm exact CLI flags (`--host`, `--port`, or env vars `MCP_HOST` / `MCP_PORT`) and whether `stateless_http` is exposed.
3. Verify the exact required and optional environment variables for `Wh1isper/mcp-email-server`:
   * IMAP connection: `MCP_EMAIL_SERVER_IMAP_HOST`, `MCP_EMAIL_SERVER_IMAP_PORT`, `MCP_EMAIL_SERVER_IMAP_SSL`, `MCP_EMAIL_SERVER_EMAIL_ADDRESS`, `MCP_EMAIL_SERVER_PASSWORD`, and whether `MCP_EMAIL_SERVER_USER_NAME` / `MCP_EMAIL_SERVER_FULL_NAME` (or similar fields) are required or defaulted.
   * Guardrails: `MCP_EMAIL_SERVER_ALLOWED_MUTATIONS`, `MCP_EMAIL_SERVER_ALLOWED_RECIPIENTS`, `MCP_EMAIL_SERVER_ENABLE_ATTACHMENT_DOWNLOAD`, `MCP_EMAIL_SERVER_ENABLE_ATTACHMENT_CONTENT`.
   * DNS rebinding: `MCP_ENABLE_DNS_REBINDING_PROTECTION`, `MCP_ALLOWED_HOSTS`, `MCP_ALLOWED_ORIGINS`.

**Exit Criteria**: Recorded pinned image tag + `@sha256` digest, verified Python/CLI entrypoint contract, and verified env var matrix.

---

### Phase 2 — Hardened Container & Auth Proxy Implementation
**Goal**: Implement the production container, startup supervisor, and (for Mode B / Tier 3) hardened streaming ASGI auth proxy.

1. **Build `src/auth_proxy.py` (Mode B / Tier 3)**:
   Improve on Section 8.2's reference snippet with production-grade lifecycle and stream handling:
   * **Fail-closed startup**: Read `MCP_BEARER_TOKEN` at startup; raise/exit immediately if unset or `< 32` characters.
   * **Constant-time verification**: Parse `Authorization: Bearer <token>` and validate via `hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))`. Return `401 Unauthorized` with `WWW-Authenticate: Bearer` when missing/malformed, and `403 Forbidden` when invalid.
   * **Client & Stream Lifecycle**: Instantiate and close `httpx.AsyncClient(base_url="http://127.0.0.1:9557", timeout=None)` inside Starlette's `lifespan` context manager. Wrap `upstream_resp.aiter_raw()` in an async generator with `try ... finally: await upstream_resp.aclose()` (or `BackgroundTask(upstream_resp.aclose)`) so client disconnects or timeouts never leak file descriptors/connections.
   * **Request Fidelity & Error Hygiene**: Forward `GET`, `POST`, and `DELETE` on `/mcp` preserving `request.url.query`, strip `host`, `authorization`, and hop-by-hop headers (`connection`, `keep-alive`, `transfer-encoding`, `te`, `trailers`, `upgrade`), and return clean `502`/`503` JSON errors on upstream connection failures without leaking tokens or tracebacks.
   * **Logging Hygiene**: Configure Uvicorn/app logging so `Authorization` headers and `MCP_BEARER_TOKEN` are never logged.
   * **Readiness `/health`**: Expose `GET /health` returning `200 OK` (`{"status": "ok"}`) with zero mailbox metadata **only after** verifying the local loopback upstream (`127.0.0.1:9557`) is reachable, returning `503` while starting up so Cloud Run does not route `/mcp` requests prematurely.
2. **Build `docker/start.sh` (or Python process supervisor)**:
   * Launch `mcp-email-server streamable-http --host 127.0.0.1 --port 9557` in the background.
   * Wait until `127.0.0.1:9557` accepts connections before/during proxy startup.
   * Supervise both processes: if `mcp-email-server` crashes, terminate `auth_proxy.py` and exit non-zero so Cloud Run replaces the unhealthy instance instead of leaving a dead backend behind a running proxy.
   * Trap and forward `SIGTERM` / `SIGINT` cleanly to both child processes.
3. **Build `Dockerfile` (supporting Mode A or Mode B)**:
   * `FROM ghcr.io/wh1isper/mcp-email-server:<pinned-tag>@sha256:<digest>`
   * Pin `starlette`, `uvicorn`, and `httpx` versions (installed into the verified container Python environment from Phase 1).
   * Run as non-root user with writable `HOME=/tmp` (if needed) and `ENV PYTHONUNBUFFERED=1`.
   * Document build/entrypoint switches clearly for **Mode A** (direct `mcp-email-server streamable-http` on `0.0.0.0:$PORT`) vs. **Mode B** (`start.sh` + `auth_proxy.py` on `0.0.0.0:$PORT`).

**Exit Criteria**: Container builds cleanly as non-root; `auth_proxy.py` and `start.sh` implement fail-closed auth, clean stream teardown, and process supervision.

---

### Phase 3 — Local Testing & Security Verification
**Goal**: Validate auth, streaming behavior, read-only guardrails, and Yahoo IMAP connectivity locally before touching GCP.

1. **Unit Tests (`tests/test_auth_proxy.py` via `pytest`)**:
   * Fail-closed startup fails when `MCP_BEARER_TOKEN` is missing, empty, or `< 32` characters.
   * `/health` returns `200` without auth when upstream is ready and `503` when upstream is down.
   * `/mcp` returns `401` (with `WWW-Authenticate: Bearer`) for missing/malformed headers and `403` for wrong tokens.
   * `/mcp` (`GET`, `POST`, `DELETE`) forwards body, query string, and SSE/chunked streams, strips `Authorization`, and closes upstream response on client disconnect.
   * Upstream connection failure returns `502`/`503` without leaking secrets.
2. **Local Docker & Yahoo IMAP Integration Verification (`tests/test_mcp_integration.py` + `docker-compose.local.yml`)**:
   * Prerequisite: Enable Yahoo 2-step verification and generate a 16-character App Password at `https://login.yahoo.com/account/security` (strip any spaces before saving to `~/.secrets/yahoo-mail-mcp/.env`).
   * Start the container locally using `--env-file ~/.secrets/yahoo-mail-mcp/.env` (never mounted/copied into the image).
   * Verify MCP Initialize + Streamable HTTP tool listing and read-only IMAP queries (folder listing, bounded search/pagination, message read). Avoid tight polling loops to respect Yahoo IMAP throttling.
   * Verify **blocked actions**: confirm `send`, `draft`, `delete`, `organize`, `append`, mark-as-read, and attachment download/content tools are unavailable or rejected.
   * Verify **DNS rebinding protection**: requests with disallowed `Host` / `Origin` headers are rejected when configured.

**Exit Criteria**: All `pytest` unit tests pass; local container passes read-only Yahoo IMAP integration and negative security tests.

---

### Phase 4 — GCP Provisioning & Secret Manager Setup
**Goal**: Provision isolated GCP resources and store secrets with least-privilege IAM.

> [!IMPORTANT]
> **Mandatory `gcloud` 4-Step Execution & Safety Protocol**
> Every `gcloud` operation executed in Phases 4 and 5 **must** follow this workflow:
> 1. **Step 1 — Syntax Validation**: Run `gcloud help <leaf_command>` for each exact leaf subcommand before proposing or executing flags (e.g., `gcloud help iam service-accounts create`, `gcloud help secrets create`, `gcloud help secrets add-iam-policy-binding`, `gcloud help artifacts repositories create`, `gcloud help run deploy`, `gcloud help run services proxy`).
> 2. **Step 2 — Parameter Verification**: Confirm required/optional flags, always supply explicit `--project=<PROJECT_ID>`, explicit `--region=us-west1` / `--location=us-west1`, and `--quiet`, and check whether `--dry-run` or `--validate-only` is supported.
> 3. **Step 3 — Dry-Run Command Proposal**: Run `--dry-run` / `--validate-only` first whenever supported.
> 4. **Step 4 — Command Proposal & Explicit User Authorization**: Operations on the prohibited denylist—specifically **IAM policy/role bindings**, **enabling GCP APIs**, **billing changes**, and any **`delete` commands**—must NEVER run autonomously; present exact commands and obtain explicit user authorization first.

**Provisioning Steps**:
1. Select or create a **dedicated personal GCP project** for blast-radius isolation (avoid mixing with commercial workloads).
2. Confirm required APIs are enabled (`run.googleapis.com`, `secretmanager.googleapis.com`, `artifactregistry.googleapis.com` — ask user approval before enabling any API).
3. Create Artifact Registry Docker repository in `us-west1` (e.g., `mcp`) to store the custom container image (`us-west1-docker.pkg.dev/<PROJECT_ID>/mcp/yahoo-mail-mcp`).
4. Create dedicated service account `yahoo-mcp-sa@<PROJECT_ID>.iam.gserviceaccount.com`.
5. Create secrets in Google Cloud Secret Manager (`--replication-policy="automatic"`):
   * `yahoo-email`
   * `yahoo-app-password`
   * `mcp-bearer-token` (Mode B only: generated with `openssl rand -hex 32 | tr -d '\n'`)
6. Bind `roles/secretmanager.secretAccessor` to `yahoo-mcp-sa` **strictly per secret** (with explicit user authorization).
7. (Mode A only) Confirm `roles/run.invoker` is granted only to the authorized personal principal.

**Exit Criteria**: Dedicated service account, Artifact Registry repo, and per-secret Secret Manager bindings verified in `<PROJECT_ID>`.

---

### Phase 5 — Cloud Run Deployment & End-to-End Acceptance Testing
**Goal**: Push the hardened container, deploy to Cloud Run in `us-west1`, and verify security and functionality end-to-end.

1. Build and push the tagged image (never unpinned `:latest` alone) to `us-west1-docker.pkg.dev/<PROJECT_ID>/mcp/yahoo-mail-mcp:<version-tag>`.
2. Deploy to Cloud Run (`yahoo-mail-mcp` in `us-west1`) with:
   * `--service-account=yahoo-mcp-sa@<PROJECT_ID>.iam.gserviceaccount.com`
   * `--min-instances=0`, `--max-instances=1`, `--timeout=3600`
   * IAM ingress matching chosen mode:
     * **Mode A**: `--no-allow-unauthenticated`
     * **Mode B**: `--allow-unauthenticated`
   * Read-only env vars: `MCP_EMAIL_SERVER_IMAP_HOST=imap.mail.yahoo.com`, `MCP_EMAIL_SERVER_IMAP_PORT=993`, `MCP_EMAIL_SERVER_IMAP_SSL=true`, `MCP_EMAIL_SERVER_ALLOWED_MUTATIONS=`, `MCP_EMAIL_SERVER_ALLOWED_RECIPIENTS=`, `MCP_EMAIL_SERVER_ENABLE_ATTACHMENT_DOWNLOAD=false`, `MCP_EMAIL_SERVER_ENABLE_ATTACHMENT_CONTENT=false`, `MCP_ENABLE_DNS_REBINDING_PROTECTION=true`, and appropriate `MCP_ALLOWED_HOSTS` (e.g., `127.0.0.1:9557` for Mode B loopback, or proxy/Cloud Run host for Mode A).
   * `--set-secrets` referencing `yahoo-email:latest`, `yahoo-app-password:latest`, and (Mode B) `mcp-bearer-token:latest`.
3. **End-to-End Acceptance Tests**:
   * **Mode A**: Unauthenticated public `curl` to `*.run.app/mcp` returns `403 Forbidden`; `gcloud run services proxy yahoo-mail-mcp --region=us-west1 --port=3000 --project=<PROJECT_ID>` succeeds and MCP client reads Yahoo Mail via `http://localhost:3000/mcp`.
   * **Mode B**: `GET /health` returns `200`; `POST /mcp` with no token returns `401`; wrong token returns `403`; valid `MCP_BEARER_TOKEN` succeeds for read-only MCP queries; mutation/attachment calls remain blocked.
   * **Logging Audit**: Inspect Cloud Logging to verify zero `Authorization` headers, `MCP_BEARER_TOKEN` values, or Yahoo App Passwords appear in logs.
4. **Complete Section 7 Pre-Deployment Security Checklist**:
   - [ ] Yahoo 2-step verification enabled and dedicated 16-character App Password generated.
   - [ ] Dedicated GCP project / isolated `yahoo-mcp-sa` service account used (not default Compute Engine SA).
   - [ ] `yahoo-email`, `yahoo-app-password` (and `mcp-bearer-token` if Mode B) stored in Secret Manager with per-secret `roles/secretmanager.secretAccessor`.
   - [ ] Cloud Run deployed with `--service-account`, `--set-secrets`, `--max-instances=1`, `--timeout=3600`, and correct IAM mode.
   - [ ] Read-only guardrails verified (`MCP_EMAIL_SERVER_ALLOWED_MUTATIONS=""`, `MCP_EMAIL_SERVER_ALLOWED_RECIPIENTS=""`, SMTP omitted, attachments disabled).
   - [ ] DNS rebinding defenses verified (`MCP_ENABLE_DNS_REBINDING_PROTECTION=true`, explicit `MCP_ALLOWED_HOSTS` / `MCP_ALLOWED_ORIGINS`).
   - [ ] Local dev secrets stored strictly under `~/.secrets/yahoo-mail-mcp/`; `.dockerignore` and `.gitignore` verified.
   - [ ] End-to-end connection and unauthenticated/unauthorized rejection (`401`/`403`) confirmed.

---

### Phase 6 — Operations, Secret Rotation & Future Expansion
**Goal**: Maintain safe day-2 operations and define gated criteria for optional future enhancements.

1. **Zero-Downtime Secret Rotation Runbook**:
   * Because `--set-secrets` resolves at container instance startup, rotate `mcp-bearer-token` or `yahoo-app-password` by: (1) adding a new Secret Manager version (`gcloud secrets versions add ...`), (2) deploying a new Cloud Run revision so new instances pick up `:latest`, (3) updating the client/agent vault, and (4) disabling then destroying the old Secret Manager version.
2. **Monitoring & Alerting**:
   * Monitor Cloud Run `401`/`403` spikes in Cloud Logging to detect brute-force probing.
   * Monitor IMAP authentication errors—Yahoo can silently invalidate App Passwords after a main account password change or security event.
3. **Optional Edge Hardening**:
   * Place **Cloud Armor** (rate limiting + static egress IP allowlisting for remote agents) or **Identity-Aware Proxy (IAP)** in front of Cloud Run if needed.
4. **Controlled Future Write Opt-In (Only After Read-Only Stability)**:
   * Start with `draft`-only before ever enabling `send`, explicitly restrict `MCP_EMAIL_SERVER_ALLOWED_RECIPIENTS` to trusted addresses/domains, and review prompt-injection exposure before granting any outbound capability.

---

## 5. Known Pitfalls & Risk Mitigations

| Risk / Pitfall | Impact | Mitigation in This Plan |
| :--- | :--- | :--- |
| **Tier 1 + Tier 3 `Authorization` Header Collision** | Cloud Run IAM OIDC token overwrites or conflicts with `MCP_BEARER_TOKEN` | Enforce explicit Mode A vs. Mode B selection in Section 2; never stack both Bearer checks on the same `Authorization` header |
| **Upstream `httpx` Streaming Leak** | Unclosed `stream=True` responses exhaust FDs/connections under SSE/disconnects | Manage `AsyncClient` in Starlette `lifespan` and always `await upstream_resp.aclose()` in generator `finally` / `BackgroundTask` |
| **Startup Race & Silent Backend Crash** | `/mcp` returns `502` on cold start or stays unhealthy if `mcp-email-server` dies | `start.sh` waits for `127.0.0.1:9557` readiness, `/health` checks upstream, and supervisor exits container if backend crashes |
| **Upstream Image Path / `USER nobody` Assumption** | Missing packages or read-only `$HOME` failures at container boot | Phase 1 explicitly inspects upstream Python/`uv` paths, CLI flags, env var schema, and writable `HOME=/tmp` before building |
| **Unpinned `:latest` Base Image** | Non-reproducible builds or unexpected upstream breaking changes | Phase 1 resolves and pins a specific release tag + `@sha256` digest in `Dockerfile` |
| **Yahoo App Password & IMAP Quirks** | Silent auth failure after password change, pasted spaces, or IMAP throttling | Strip spaces when storing secrets, use bounded pagination (no tight polling), and document rotation runbook |
| **Scale-to-Zero Session Reset (`--min-instances=0`)** | Existing stateful MCP session ID invalidates after idle scale-down | Document client reconnect/re-initialize expectation, keep `--max-instances=1`, and check upstream `stateless_http` support in Phase 1 |
