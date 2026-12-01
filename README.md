# Personal Yahoo Mail MCP Server on Google Cloud Run

A security-hardened personal Yahoo Mail Model Context Protocol (MCP) server designed to run on Google Cloud Run using native **Streamable HTTP** (`/mcp`).

## Architecture Overview

- **Base MCP Server**: [`Wh1isper/mcp-email-server`](https://github.com/Wh1isper/mcp-email-server) (Python / FastMCP, BSD-3-Clause) over native Streamable HTTP (`/mcp`).
- **Yahoo Mail Connectivity**: Yahoo 16-character **App Password** (requires 2-step verification) over IMAP implicit TLS (`imap.mail.yahoo.com:993`), avoiding Yahoo OAuth2 commercial access requirements.
- **Read-Only Default Posture**: Starts strictly read-only (`MCP_EMAIL_SERVER_ALLOWED_MUTATIONS=""`, `MCP_EMAIL_SERVER_ALLOWED_RECIPIENTS=""`, SMTP omitted, and attachment downloads/content disabled).
- **Cloud Run & Secret Manager**: Deploys to `us-west1` with a dedicated least-privilege service account (`yahoo-mcp-sa`), per-secret Google Cloud Secret Manager bindings (`--set-secrets`), `--min-instances=0`, `--max-instances=1`, and `--timeout=3600`.
- **Authentication Options**:
  - **Tier 1 — Private IAM + Local Proxy**: `--no-allow-unauthenticated` (`roles/run.invoker`) accessed locally via `gcloud run services proxy`.
  - **Tier 3 — Public Ingress + Fail-Closed Bearer Token Proxy**: `--allow-unauthenticated` at Cloud Run IAM, fronted by an in-container Starlette/Uvicorn/httpx streaming proxy (`auth_proxy.py`) validating a 256-bit `MCP_BEARER_TOKEN` in constant time (`hmac.compare_digest`) before forwarding to loopback-only `mcp-email-server` (`127.0.0.1:9557`).

## Documentation

- [Architecture & Security Guide](./Personal%20Yahoo%20Mail%20MCP%20Server%20on%20Google%20Cloud%20Run%20%E2%80%94%20Architecture%20%26%20Security%20Guide.md)
- [Development Plan](./DEVELOPMENT_PLAN.md)

## Security Notice

> [!CAUTION]
> **This is a public repository.**
> Never commit `.env` files, Yahoo App Passwords, `MCP_BEARER_TOKEN` values, GCP service account keys, or personal email addresses. Keep all local development secrets outside this repository under `~/.secrets/yahoo-mail-mcp/`.
