# Personal Yahoo Mail MCP Server on Google Cloud Run

A security-hardened personal Yahoo Mail Model Context Protocol (MCP) server designed to run on Google Cloud Run using native **Streamable HTTP** (`/mcp`).

## Architecture Overview

- **Base MCP Server**: [`Wh1isper/mcp-email-server`](https://github.com/Wh1isper/mcp-email-server) (`1.17.0`, BSD-3-Clause) over native Streamable HTTP (`/mcp`), pinned to immutable multi-arch digest:
  `ghcr.io/wh1isper/mcp-email-server:1.17.0@sha256:3ffd7658d976ee2c70e7b090dccee607aa062b72164cba91ab8e9513a2331fef`
- **Active Deployment Mode — Mode B (Tier 3: Public Ingress + Per-Agent Bearer Auth Proxy)**:
  - Cloud Run IAM is configured for direct agent HTTPS access (`--allow-unauthenticated`), fronted in-container by `src/auth_proxy.py` (Starlette + Uvicorn + httpx) listening on `0.0.0.0:$PORT` (`8080`).
  - `auth_proxy.py` enforces **per-agent named Bearer tokens** via `MCP_BEARER_TOKENS` (a required JSON object mapping `agent_name -> token`, e.g. `{"agent_alpha":"<64-char-hex>"}`).
  - Startup **fails closed** if `MCP_BEARER_TOKENS` is missing, invalid JSON, empty, contains invalid agent names (`^[a-zA-Z0-9._-]{1,64}$`), has tokens shorter than 32 chars or with surrounding whitespace, or has duplicate tokens.
  - Requests are validated in constant time (`hmac.compare_digest` across all configured agents without short-circuiting), returning `401` (`WWW-Authenticate: Bearer`) for missing/malformed headers and `403` for invalid tokens.
  - Audit logs (`auth_proxy.audit`) record `agent=<agent_name>`, HTTP method, path, and status without logging `Authorization` headers or token values.
  - Authenticated `/mcp` (`GET`, `POST`, `DELETE`) traffic streams to the internal loopback `mcp-email-server` bound strictly to `127.0.0.1:9557`.
  - Unauthenticated `GET /health` probes `127.0.0.1:9557` reachability (`200` `{"status": "ok"}` or `503` `{"status": "starting"}`).
  - *Alternative*: **Mode A (Tier 1)** uses `--no-allow-unauthenticated` + `gcloud run services proxy` without the Bearer proxy.
- **Yahoo Mail & AT&T Mail Connectivity**:
  - Standard Yahoo accounts (`@yahoo.com`): `MCP_EMAIL_SERVER_IMAP_HOST=imap.mail.yahoo.com` (port `993`, implicit TLS/SSL) with a 16-character **Yahoo App Password** (requires 2-step verification).
  - AT&T / Currently.com Yahoo-hosted accounts (`@att.net`, `@sbcglobal.net`, `@bellsouth.net`): `MCP_EMAIL_SERVER_IMAP_HOST=imap.mail.att.net` (port `993`, implicit TLS/SSL) with a 16-character **AT&T Secure Mail Key**.
  - Avoids Yahoo OAuth2 commercial access requirements.
- **Strictly Read-Only Default Posture**:
  - `MCP_EMAIL_SERVER_ALLOWED_MUTATIONS=""` and `MCP_EMAIL_SERVER_ALLOWED_RECIPIENTS=""`
  - `MCP_EMAIL_SERVER_ENABLE_ATTACHMENT_DOWNLOAD=false`, `MCP_EMAIL_SERVER_ENABLE_ATTACHMENT_CONTENT=false`, `MCP_EMAIL_SERVER_ENABLE_PGP_DECRYPTION=false`, `MCP_EMAIL_SERVER_ALLOW_PROTOCOL_COMMANDS=false`
  - SMTP variables (`MCP_EMAIL_SERVER_SMTP_HOST`, etc.) intentionally omitted (`outgoing=None`)
  - `MCP_ENABLE_DNS_REBINDING_PROTECTION=true`, `MCP_ALLOWED_HOSTS=127.0.0.1:9557,localhost:9557`
- **Cloud Run & Secret Manager**: Deploys to `us-west1` with a dedicated least-privilege service account (`yahoo-mcp-sa`), per-secret Google Cloud Secret Manager bindings (`--set-secrets`), `--min-instances=0`, `--max-instances=1` (required because upstream `mcp-email-server` `1.17.0` hardcodes `stateless_http=False`), and `--timeout=3600`.

## Local Development & Testing

1. Copy `.env.example` outside the repository to `~/.secrets/yahoo-mail-mcp/.env` and populate your Yahoo App Password (or AT&T Secure Mail Key + `MCP_EMAIL_SERVER_IMAP_HOST=imap.mail.att.net`) and generated `MCP_BEARER_TOKENS` (`openssl rand -hex 32`).
2. Run unit tests and lint:
   ```sh
   ruff check src tests
   pytest -v
   ```
3. Run the Phase 3 local integration suite against Docker (Windows PowerShell):
   ```powershell
   ./scripts/test-local-yahoo.ps1
   ```
4. Or build and run locally with Docker Compose:
   ```sh
   docker compose -f docker-compose.local.yml config --no-env-resolution
   docker compose -f docker-compose.local.yml up --build
   ```

## Documentation

- [Architecture & Security Guide](./Personal%20Yahoo%20Mail%20MCP%20Server%20on%20Google%20Cloud%20Run%20%E2%80%94%20Architecture%20%26%20Security%20Guide.md)
- [Development Plan](./DEVELOPMENT_PLAN.md)

## Security Notice

> [!CAUTION]
> **This is a public repository.**
> Never commit `.env` files, Yahoo App Passwords, `MCP_BEARER_TOKENS` values, GCP service account keys, or personal email addresses. Keep all local development secrets outside this repository under `~/.secrets/yahoo-mail-mcp/`.
