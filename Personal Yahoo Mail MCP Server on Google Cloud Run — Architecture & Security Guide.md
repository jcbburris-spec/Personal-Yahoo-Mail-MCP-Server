# **Personal Yahoo Mail MCP Server on Google Cloud Run — Architecture & Security Guide**

# **1\. Executive Summary & Recommended Stack**

This document establishes the production architecture and security hardening baseline for running a personal Yahoo Mail Model Context Protocol (MCP) server hosted on Google Cloud Run.

* **Recommended Open-Source Base**: [Wh1isper/mcp-email-server](https://github.com/Wh1isper/mcp-email-server) (Python / FastMCP, 411 stars, 141 forks, BSD-3-Clause, actively maintained with multi-arch Docker images at `ghcr.io/wh1isper/mcp-email-server`).  
* **Yahoo Mail Connection**: **Yahoo App Password over IMAP/SMTP** (`imap.mail.yahoo.com:993` implicit TLS; optional `smtp.mail.yahoo.com:465` implicit TLS) rather than Yahoo OAuth2, because Yahoo OAuth2 IMAP/SMTP access requires formal developer approval and a [Yahoo Mail Products Commercial Access Agreement](https://developer.nylas.com/docs/provider-guides/yahoo-authentication/).  
* **Cloud Run Transport**: Native **Streamable HTTP** (`/mcp`) rather than `stdio` (unsupported on [Cloud Run](https://docs.cloud.google.com/run/docs/host-mcp-servers)) or deprecated legacy `sse`.  
* **Primary Security Boundary**: Deploy Cloud Run with `--no-allow-unauthenticated` (requiring `roles/run.invoker`), connect from local clients via `gcloud run services proxy`, store credentials in **Google Cloud Secret Manager** injected via `--set-secrets` using a **dedicated least-privilege service account** (`roles/secretmanager.secretAccessor` bound per secret), and lock the server to **read-only mode** initially (`MCP_EMAIL_SERVER_ALLOWED_MUTATIONS=""`, `MCP_EMAIL_SERVER_ALLOWED_RECIPIENTS=""`).

# **2\. Evaluation of Open-Source Starting Points**

| Repository | Tech Stack | License | Transports | Auth & Security | Verdict |
| :---- | :---- | :---- | :---- | :---- | :---- |
| [**Wh1isper/mcp-email-server**](https://github.com/Wh1isper/mcp-email-server) ([Docs](https://mcp-email-server.wh1isper.top/)) | Python (FastMCP) | BSD-3-Clause | `stdio, sse, native streamable-http (/mcp)` | Relies on proxy/Cloud Run IAM per [Transports docs](https://mcp-email-server.wh1isper.top/transports/); features DNS rebinding protection (`MCP_ALLOWED_HOSTS`, `MCP_ALLOWED_ORIGINS`), `allowed_mutations` (empty \= read-only), `allowed_recipients`, redacted logs, and disabled attachment downloads by default | **Recommended**: Active, native Streamable HTTP, strong mail-layer guardrails, env-var friendly |
| [**jtokib/yahoo-mail-mcp-server**](https://github.com/jtokib/yahoo-mail-mcp-server) | Node.js 18+ (`@modelcontextprotocol/sdk`, `imap`, `mailparser`) | MIT | `stdio, sse (/mcp/sse)` | Built-in OAuth 2.0 Authorization Code \+ PKCE (`OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET`), UID-based operations, soft delete to Trash, **no send tool** | **Best Node.js / Claude.ai Web Alternative**: Useful if built-in OAuth2 PKCE is required for a hosted client; uses legacy SSE and opens a new IMAP connection per request |
| [**thegreystone/mcp-email**](https://github.com/thegreystone/mcp-email) | Java / Quarkus native binary | Not specified | `stdio` | Destructive/outbound tools disabled by default (`EMAIL_ALLOW_DELETION`) | Good local CLI/desktop design, but lacks native HTTP/Streamable HTTP for Cloud Run |
| [**non-dirty/imap-mcp**](https://github.com/non-dirty/imap-mcp) | Python (`uv`) | Not specified | `stdio` | Tailored to Gmail OAuth2 `config.yaml` | Not ideal for Cloud Run or Yahoo without significant refactoring |
| [**caymanjay97/yahoo-mail-mcp**](https://github.com/caymanjay97/yahoo-mail-mcp) | Python | Not specified | `stdio` | Comprehensive IMAP/SMTP tools (read, search, move, delete, archive, send, reply) | Niche Yahoo-specific alternative; smaller community footprint than `Wh1isper/mcp-email-server` |

# **3\. Yahoo Mail Connection: App Password vs. OAuth2**

## **Path A: Yahoo App Password over IMAP/SMTP (Recommended for Personal Use)**

* **Endpoints**: IMAP `imap.mail.yahoo.com` port `993` (implicit TLS/SSL); SMTP `smtp.mail.yahoo.com` port `465` (implicit TLS) or `587` (STARTTLS) ([Reolink Guide](https://reolink.com/blog/yahoo-mail-app-password/), [Unified Inbox](https://inboxes.ai/blog/app-password-not-working)).  
* **Setup**: Requires 2-step verification enabled on the Yahoo account; generate a 16-character app password at `https://login.yahoo.com/account/security` ([jtokib README](https://github.com/jtokib/yahoo-mail-mcp-server)).  
* **Quirks & Limitations**:  
  * Yahoo can silently invalidate existing app passwords after a main account password change or security event ([Unified Inbox](https://inboxes.ai/blog/app-password-not-working)).  
  * Pasting spaces from the generated code causes authentication failures.  
  * Yahoo throttles excessive or rapid IMAP connections—avoid polling loops and use bounded pagination ([jtokib README](https://github.com/jtokib/yahoo-mail-mcp-server)).  
  * Free Yahoo accounts retain soft-deleted messages in Trash for 7 days.

## **Path B: Yahoo OAuth2 (`XOAUTH2` / `OAUTHBEARER`)**

* **Protocol**: Uses Yahoo's `https://api.login.yahoo.com/oauth2/request_auth` and `get_token` endpoints with `mail-r` (read) or `mail-w` (read/write) scopes, passing SASL `OAUTHBEARER` base64 tokens to IMAP/SMTP ([Yahoo Sender Hub](https://senders.yahooinc.com/developer/documentation/), [Yahoo OAuth2 Guide](https://developer.yahoo.com/oauth2/guide/)).  
* **Why Not Recommended for Personal Servers**: Accessing Yahoo IMAP/SMTP via OAuth2 requires submitting a Yahoo Mail API Access form and signing a **Yahoo Mail Products Commercial Access Agreement** ([Nylas Yahoo Auth Guide](https://developer.nylas.com/docs/provider-guides/yahoo-authentication/)), plus managing refresh-token rotation.

# **4\. Cloud Run Hosting Architecture for Remote MCP**

## **Transport Selection**

Cloud Run does not support `stdio` ([Host MCP servers on Cloud Run](https://docs.cloud.google.com/run/docs/host-mcp-servers)). Use **Streamable HTTP** (single /mcp endpoint supporting POST and GET), which replaced legacy sse in the March 2025 MCP specification ([Google Cloud Blog](https://cloud.google.com/blog/topics/developers-practitioners/build-and-deploy-a-remote-mcp-server-to-google-cloud-run-in-under-10-minutes), [DEV Community](https://dev.to/jefe_cool/mcp-transports-explained-stdio-vs-streamable-http-and-when-to-use-each-3lco)).

## **Stdio-to-HTTP Bridge**

If wrapping a `stdio`\-only server, [supercorp-ai/supergateway](https://github.com/supercorp-ai/supergateway) (`supercorp/supergateway:uvx`) can wrap it with:

```
supergateway --outputTransport streamableHttp --apiKey "$MCP_API_KEY" -- stdio-command...
```

Native Streamable HTTP (`Wh1isper/mcp-email-server streamable-http`) is preferred to avoid subprocess overhead.

## **Session & Timeout Handling**

Stateful MCP sessions break across multiple Cloud Run instances with 404 on POST /mcp because Cloud Run session affinity is best-effort only ([Shipping an MCP server on Google Cloud](https://medium.com/google-cloud/shipping-an-mcp-server-on-google-cloud-907154f755b5), [Encore Cloud Run WebSockets](https://encore.dev/articles/cloud-run-websockets)).

**Fix for Personal MCP**:

* Set `--max-instances=1` (ensuring all requests land on a single instance when warm) or enable stateless HTTP (`stateless_http=True` in FastMCP).  
* Set `--timeout=3600` (max 60 minutes, up from the 5-minute default) if holding long-lived streaming connections.

## **Scaling & Cost (`min-instances`)**

Use `--min-instances=0` (scale-to-zero) for near-\$0 personal hosting (within Cloud Run's 2M requests/month free tier per [2025 Cloud Hosting Benchmarks](https://drive.google.com/file/d/1_LvMpwtKRvBoHs9tw2KoK7j-PqbHmiQr/view?usp=drivesdk)), accepting a short cold start on the first request. Use \--min-instances=1 only if instant response is required.

## **Container Contract & Entrypoint**

* Container must listen on `0.0.0.0:$PORT` (Cloud Run injects `PORT`, typically `8080`).  
* Use a slim base image (`python:3.13-slim` with `uv` or `ghcr.io/wh1isper/mcp-email-server`), set `ENV PYTHONUNBUFFERED=1`, run as a non-root user, and never bake `.env` files or credentials into image layers ([Wh1isper Security](https://mcp-email-server.wh1isper.top/security/)).

```
FROM ghcr.io/wh1isper/mcp-email-server:latest
ENV PYTHONUNBUFFERED=1
EXPOSE 8080
CMD ["sh", "-c", "MCP_HOST=0.0.0.0 MCP_PORT=${PORT:-8080} mcp-email-server streamable-http"]
```

# **5\. Secret Manager & Security Hardening**

## **A. Secret Manager & Least-Privilege Service Account**

Store `YAHOO_EMAIL`, `YAHOO_APP_PASSWORD`, and (if using app-level Bearer auth) `MCP_AUTH_TOKEN` in Google Cloud Secret Manager.

```
# Store secrets
echo -n "user@yahoo.com" | gcloud secrets create yahoo-email --data-file=- --replication-policy="automatic"
echo -n "abcd1234efgh5678" | gcloud secrets create yahoo-app-password --data-file=- --replication-policy="automatic"

# Create dedicated service account
gcloud iam service-accounts create yahoo-mcp-sa \
  --display-name="Yahoo Mail MCP Service Account"

# Grant per-secret access (least privilege)
gcloud secrets add-iam-policy-binding yahoo-email \
  --member="serviceAccount:yahoo-mcp-sa@PROJECT_ID.iam.gserviceaccount.com" \
  --role="roles/secretmanager.secretAccessor"

gcloud secrets add-iam-policy-binding yahoo-app-password \
  --member="serviceAccount:yahoo-mcp-sa@PROJECT_ID.iam.gserviceaccount.com" \
  --role="roles/secretmanager.secretAccessor"
```

Inject secrets into Cloud Run at deploy time via `--set-secrets` ([OneUptime GCP Guide](https://oneuptime.com/blog/post/2026-02-17-how-to-access-secret-manager-secrets-from-cloud-run-as-environment-variables-in-gcp/view)):

```
gcloud run deploy yahoo-mail-mcp \
  --image=ghcr.io/wh1isper/mcp-email-server:latest \
  --region=us-west1 \
  --no-allow-unauthenticated \
  --service-account=yahoo-mcp-sa@PROJECT_ID.iam.gserviceaccount.com \
  --max-instances=1 \
  --timeout=3600 \
  --set-env-vars="MCP_EMAIL_SERVER_IMAP_HOST=imap.mail.yahoo.com,MCP_EMAIL_SERVER_IMAP_PORT=993,MCP_EMAIL_SERVER_ALLOWED_MUTATIONS=,MCP_EMAIL_SERVER_ALLOWED_RECIPIENTS=" \
  --set-secrets="MCP_EMAIL_SERVER_EMAIL_ADDRESS=yahoo-email:latest,MCP_EMAIL_SERVER_PASSWORD=yahoo-app-password:latest"
```

## **B. Securing the Remote MCP Endpoint**

```
[ Local MCP Client ] ---> ( localhost:3000 ) ---> [ gcloud run proxy ]
                                                           |
                                               Google IAM Authorization
                                                           |
                                                           v
[ Cloud Run Service ] <--- ( Streamable HTTP /mcp ) <--- [ Service Ingress ]
        |
        +---> [ Secret Manager ] (Fetch credentials via Service Account)
        +---> [ Yahoo Mail IMAP ] (TLS 993 read-only)
```

### **Tier 1 — Private IAM \+ Local Proxy (Recommended for Desktop/CLI Clients)**

Deploy with `--no-allow-unauthenticated` so Cloud Run enforces roles/run.invoker before any container code runs ([Host MCP servers on Cloud Run](https://docs.cloud.google.com/run/docs/host-mcp-servers)).

Connect locally using `gcloud`:h  
gcloud run services proxy yahoo-mail-mcp \--region us-west1 \--port=3000

````
Point your local MCP client to `http://localhost:3000/mcp` (or wrap using `npx -y mcp-remote http://localhost:3000/mcp`).

#### Tier 2 — Cloud Run IAM + OIDC ID Token (For Cloud/Automated Agents)
Clients fetch a Google OIDC ID token matching the `*.run.app` audience and supply it in requests:
```http
Authorization: Bearer <OIDC_TOKEN>
````

### **Tier 3 — Public Ingress \+ App-Level Auth (Only for Hosted Web Clients)**

Because `Wh1isper/mcp-email-server` does not enforce HTTP endpoint auth natively, front it with OAuth 2.0 \+ PKCE (as implemented in `jtokib/yahoo-mail-mcp-server`) or a fail-closed Bearer token middleware (generating a 256-bit token via openssl rand \-hex 32 checked in constant time). Configure `MCP_ALLOWED_HOSTS` and `MCP_ALLOWED_ORIGINS` to prevent DNS rebinding, and optionally add **Cloud Armor** (IP allowlists, rate limits) or **Identity-Aware Proxy (IAP)** ([This is Cloud Run](https://medium.com/google-developer-experts/this-is-cloud-run-configuration-6879eb90b387)).

## **C. Email-Specific Safeguards & Rate Limiting**

* **Start Read-Only**: Omit SMTP environment variables (`MCP_EMAIL_SERVER_SMTP_HOST`) and set `MCP_EMAIL_SERVER_ALLOWED_MUTATIONS=""` and `MCP_EMAIL_SERVER_ALLOWED_RECIPIENTS=""`. Per [Wh1isper Configuration](https://mcp-email-server.wh1isper.top/configuration/), this blocks `draft`, `organize`, `delete`, `send`, `append`, and implicit mark-as-read operations.  
* **Disable Attachment Exfiltration**: Keep `MCP_EMAIL_SERVER_ENABLE_ATTACHMENT_DOWNLOAD=false` and `MCP_EMAIL_SERVER_ENABLE_ATTACHMENT_CONTENT=false`.  
* **Prompt Injection Defense**: Treat all email subjects, bodies, and headers as untrusted data. If enabling `draft` or `send` later, restrict `MCP_EMAIL_SERVER_ALLOWED_RECIPIENTS` to explicit trusted addresses or domains.  
* **Rate Limiting**: Apply request limits at the proxy/Cloud Armor layer and avoid tight polling loops to remain within Yahoo's IMAP connection limits.

# **6\. Alignment with Existing Cloud Run Standards**

This design integrates with established project patterns while maintaining complete isolation for personal email access:

* **Region & Runtime**: Target `us-west1` and pin container base image digests (matching production standards such as `node:22.23-slim` pinning).  
* **Local Secrets Hygiene**: Keep local `.env` or configuration test files outside the repository under `~/.secrets/yahoo-mail-mcp/` (following existing `~/.secrets/` rules). Never run bare `docker compose config` without `--no-env-resolution`.  
* **Fail-Closed Auth**: Follow strict fail-closed patterns for custom application-level Bearer tokens—refuse to boot the container if mandatory security environment variables are missing.  
* **Blast-Radius Isolation**: Deploy this personal MCP server in a **dedicated personal GCP project** (or use an isolated service account and Secret Manager namespaces) to avoid mixing privileges with commercial workloads.

# **7\. Pre-Deployment Security Checklist**

- [ ] Enabled 2-step verification on the Yahoo account and generated a dedicated 16-character App Password.  
- [ ] Created a dedicated GCP project (or isolated service account `yahoo-mcp-sa`) without using the default Compute Engine service account.  
- [ ] Stored secrets (`yahoo-email`, `yahoo-app-password`) in Secret Manager and granted `roles/secretmanager.secretAccessor` strictly per secret.  
- [ ] Configured Cloud Run deployment with `--no-allow-unauthenticated`, `--service-account`, `--set-secrets`, `--max-instances=1`, and `--timeout=3600`.  
- [ ] Verified read-only guardrails: `MCP_EMAIL_SERVER_ALLOWED_MUTATIONS=""`, `MCP_EMAIL_SERVER_ALLOWED_RECIPIENTS=""`, omitted SMTP settings, and disabled attachments.  
- [ ] Verified DNS rebinding defenses (`MCP_ENABLE_DNS_REBINDING_PROTECTION=true`, along with explicit `MCP_ALLOWED_HOSTS` / `MCP_ALLOWED_ORIGINS` when using proxies).  
- [ ] Stored local development secrets outside the repository in `~/.secrets/yahoo-mail-mcp/` and validated `.dockerignore` / `.gitignore` rules.  
- [ ] Confirmed successful end-to-end connection via `gcloud run services proxy` and verified `403 Forbidden` responses on unauthenticated public requests.

# **8\. Bearer Token Authentication Layer for Direct Remote Agent Access**

When remote AI agents need to connect directly to your Cloud Run `/mcp` endpoint using a static Bearer token stored in their secure vault (rather than tunneling through `gcloud run services proxy`), you must enforce authentication at the application layer before any MCP request reaches [Wh1isper/mcp-email-server](https://github.com/Wh1isper/mcp-email-server).

## **8.1 Bearer Token Auth Architecture**

Because `Wh1isper/mcp-email-server` does not ship built-in HTTP Bearer authentication on its `streamable-http` transport ([Transports Docs](https://mcp-email-server.wh1isper.top/transports/)), add a lightweight ASGI authentication layer in front of `/mcp`:

* **Option A — In-Container Loopback Proxy (Zero Upstream Code Changes)**: Run `mcp-email-server streamable-http --host 127.0.0.1 --port 9557` bound strictly to loopback inside the container, and run a lightweight Python ASGI/Starlette streaming proxy on `0.0.0.0:$PORT` that validates `Authorization: Bearer <token>` and forwards `/mcp` to `http://127.0.0.1:9557/mcp`.  
* **Option B — Direct FastMCP ASGI Middleware**: If customizing the Python entrypoint directly, wrap the FastMCP Starlette app via `mcp.http_app(path="/mcp", middleware=[...])` (passing `lifespan=mcp_app.lifespan` if mounted in a parent Starlette/FastAPI app, per [FastMCP HTTP Deployment](https://gofastmcp.com/docs/deployment/http)). Use a pure ASGI middleware (rather than `BaseHTTPMiddleware`) so SSE/Streamable HTTP responses stream without buffering.  
* **Fail-Closed Constant-Time Validation**:  
  * Read `MCP_BEARER_TOKEN` from the environment at startup; **fail closed** (refuse to start or reject all requests) if `MCP_BEARER_TOKEN` is missing or shorter than 32 characters (mirroring BakingBuddhi's fail-closed `METRICS_TOKEN` pattern).  
  * Extract the token from `Authorization: Bearer <token>` and validate it using `hmac.compare_digest(provided_token.encode(), expected_token.encode())` to prevent timing side-channel attacks.  
  * Return `401 Unauthorized` (with `WWW-Authenticate: Bearer`) when the header is missing or malformed, and `403 Forbidden` when the token is invalid.  
  * Keep `/health` lightweight for Cloud Run startup/liveness probes (returning `200 OK` without exposing mailbox metadata).

## **8.2 Practical Python ASGI Wrapper & Dockerfile**

Include a clean code block for `auth_proxy.py` (using Starlette \+ `httpx` \+ `uvicorn`, streaming `/mcp` to `127.0.0.1:9557/mcp` after `hmac.compare_digest` verification):

```py
import hmac
import os
import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

EXPECTED_TOKEN = os.environ.get("MCP_BEARER_TOKEN", "")
if len(EXPECTED_TOKEN) < 32:
    raise RuntimeError("MCP_BEARER_TOKEN must be set (min 32 chars) — failing closed.")

UPSTREAM_URL = "http://127.0.0.1:9557"
client = httpx.AsyncClient(base_url=UPSTREAM_URL, timeout=None)

def is_authorized(request: Request) -> tuple[bool, int]:
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer "):
        return False, 401
    provided = auth[len("Bearer "):].strip()
    if not hmac.compare_digest(provided.encode("utf-8"), EXPECTED_TOKEN.encode("utf-8")):
        return False, 403
    return True, 200

async def health(_: Request) -> JSONResponse:
    return JSONResponse({"status": "ok"})

async def proxy_mcp(request: Request) -> Response:
    ok, status = is_authorized(request)
    if not ok:
        headers = {"WWW-Authenticate": "Bearer"} if status == 401 else {}
        return JSONResponse({"error": "Unauthorized"}, status_code=status, headers=headers)

    body = await request.body()
    req_headers = {k: v for k, v in request.headers.items() if k.lower() not in ("host", "authorization")}
    upstream_req = client.build_request(request.method, request.url.path, headers=req_headers, content=body)
    upstream_resp = await client.send(upstream_req, stream=True)

    return StreamingResponse(
        upstream_resp.aiter_raw(),
        status_code=upstream_resp.status_code,
        headers={k: v for k, v in upstream_resp.headers.items() if k.lower() != "transfer-encoding"},
    )

app = Starlette(
    routes=[
        Route("/health", health, methods=["GET"]),
        Route("/mcp", proxy_mcp, methods=["GET", "POST", "DELETE"]),
    ]
)

if __name__ == "__main__":
        uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
```

Include a companion `Dockerfile` and `start.sh` snippet:

```
FROM ghcr.io/wh1isper/mcp-email-server:latest
USER root
RUN pip install --no-cache-dir starlette uvicorn httpx
COPY auth_proxy.py /app/auth_proxy.py
COPY start.sh /app/start.sh
RUN chmod +x /app/start.sh
USER nobody
ENV PYTHONUNBUFFERED=1
CMD ["/app/start.sh"]
```

Where `start.sh` starts `mcp-email-server streamable-http --host 127.0.0.1 --port 9557 &` and then `exec python /app/auth_proxy.py`. (Note: set `MCP_ALLOWED_HOSTS` to include `127.0.0.1:9557,localhost:9557` or your Cloud Run hostname per [Wh1isper DNS Rebinding Docs](https://mcp-email-server.wh1isper.top/transports/) so `Host` validation passes.)

## **8.3 Updated Cloud Run Configuration & `gcloud run deploy`**

* **IAM Ingress Switch**: Change from `--no-allow-unauthenticated` to `--allow-unauthenticated` at the Cloud Run IAM layer so remote AI agents can reach the HTTPS endpoint directly without a Google OIDC token, relying on the app-level `MCP_BEARER_TOKEN` check for authorization ([Cloud Run Authentication Overview](https://medium.com/google-developer-experts/this-is-cloud-run-configuration-6879eb90b387)).  
* **Secret Manager Injection**: Create the `mcp-bearer-token` secret and grant `roles/secretmanager.secretAccessor` to your dedicated `yahoo-mcp-sa` service account ([gcloud secrets add-iam-policy-binding](https://docs.cloud.google.com/sdk/gcloud/reference/secrets/add-iam-policy-binding)), then inject all three secrets via `--set-secrets`:

```sh
# 1. Generate a 256-bit Bearer token and store in Secret Manager
openssl rand -hex 32 | tr -d '\n' | gcloud secrets create mcp-bearer-token \
  --data-file=- --replication-policy="automatic"

# 2. Grant least-privilege access to the dedicated service account
gcloud secrets add-iam-policy-binding mcp-bearer-token \
  --member="serviceAccount:yahoo-mcp-sa@PROJECT_ID.iam.gserviceaccount.com" \
  --role="roles/secretmanager.secretAccessor"

# 3. Deploy to Cloud Run (read-only defaults preserved)
gcloud run deploy yahoo-mail-mcp \
  --image us-west1-docker.pkg.dev/PROJECT_ID/mcp/yahoo-mail-mcp:latest \
  --region us-west1 \
  --service-account yahoo-mcp-sa@PROJECT_ID.iam.gserviceaccount.com \
  --allow-unauthenticated \
  --min-instances=0 \
  --max-instances=1 \
  --timeout=3600 \
  --set-env-vars="MCP_EMAIL_SERVER_IMAP_HOST=imap.mail.yahoo.com,MCP_EMAIL_SERVER_IMAP_PORT=993,MCP_EMAIL_SERVER_IMAP_SSL=true,MCP_EMAIL_SERVER_ALLOWED_MUTATIONS=,MCP_EMAIL_SERVER_ALLOWED_RECIPIENTS=,MCP_EMAIL_SERVER_ENABLE_ATTACHMENT_DOWNLOAD=false,MCP_EMAIL_SERVER_ENABLE_ATTACHMENT_CONTENT=false,MCP_ALLOWED_HOSTS=127.0.0.1:9557" \
    --set-secrets="MCP_BEARER_TOKEN=mcp-bearer-token:latest,MCP_EMAIL_SERVER_EMAIL_ADDRESS=yahoo-email:latest,MCP_EMAIL_SERVER_PASSWORD=yahoo-app-password:latest"
```

## **8.4 Token Hygiene & Operational Monitoring**

* **Token Generation**: Always generate a 256-bit cryptographically random token (`openssl rand -hex 32`) and store it only in Google Cloud Secret Manager and the remote AI agent's encrypted secret vault.  
* **Zero-Downtime Rotation**: Add a new version to `mcp-bearer-token` (`gcloud secrets versions add mcp-bearer-token --data-file=-`), deploy a new Cloud Run revision (since `--set-secrets` env vars resolve at instance startup per [Encore Secret Manager Guide](https://encore.dev/articles/google-secret-manager-cloud-run)), update the agent's vault, and disable/destroy the old Secret Manager version.  
* **Request Logging & Abuse Prevention**: Monitor Cloud Run HTTP `401`/`403` spikes in Cloud Logging to detect brute-force probing, never log the `Authorization` header or `MCP_BEARER_TOKEN` value, and optionally place **Cloud Armor** (rate limiting \+ IP allowlisting if your agent uses static egress IPs) in front of the service ([This is Cloud Run](https://medium.com/google-developer-experts/this-is-cloud-run-configuration-6879eb90b387)).