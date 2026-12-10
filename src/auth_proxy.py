"""Fail-closed streaming ASGI reverse proxy with per-agent Bearer authentication."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import inspect
import json
import logging
import math
import os
import re
import time
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import urlsplit

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.datastructures import Headers
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route
from starlette.types import Receive, Scope, Send

AGENT_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")
MIN_TOKEN_LENGTH = 32
DEFAULT_UPSTREAM_URL = "http://127.0.0.1:9557"
DEFAULT_HEALTH_CHECK_TIMEOUT = 2.0
DEFAULT_HEALTH_CACHE_TTL = 1.0
DEFAULT_UPSTREAM_CONNECT_TIMEOUT = 10.0
DEFAULT_UPSTREAM_WRITE_TIMEOUT = 10.0
DEFAULT_UPSTREAM_POOL_TIMEOUT = 5.0
DEFAULT_MAX_REQUEST_BODY_BYTES = 1_048_576

HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "upgrade",
        "transfer-encoding",
    }
)

REQUEST_STRIP_HEADERS = HOP_BY_HOP_HEADERS | frozenset({"host", "authorization", "content-length"})

audit_logger = logging.getLogger("auth_proxy.audit")


class _SecretScrubFilter(logging.Filter):
    """Defense-in-depth filter ensuring configured tokens or Bearer headers are never logged."""

    def __init__(self, tokens: tuple[str, ...] = ()) -> None:
        super().__init__()
        self._tokens = tuple(t for t in tokens if t)
        self._bearer_re = re.compile(r"(?i)\bBearer\s+\S+")

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        scrubbed = self._bearer_re.sub("Bearer [REDACTED]", msg)
        for token in self._tokens:
            if token in scrubbed:
                scrubbed = scrubbed.replace(token, "[REDACTED]")
        if scrubbed != msg:
            record.msg = scrubbed
            record.args = ()
        return True


def _validate_token_mapping(mapping: Any) -> tuple[tuple[str, bytes], ...]:
    """Validate an agent->token mapping and return UTF-8 encoded (agent, token) pairs."""
    if not isinstance(mapping, Mapping) or not mapping:
        raise RuntimeError(
            "MCP_BEARER_TOKENS must be a non-empty JSON object mapping agent names to tokens."
        )

    entries: list[tuple[str, bytes]] = []
    seen_tokens: set[str] = set()

    for agent_name, token in mapping.items():
        if not isinstance(agent_name, str) or not isinstance(token, str):
            raise RuntimeError("MCP_BEARER_TOKENS keys and values must all be strings.")
        if not AGENT_NAME_RE.fullmatch(agent_name):
            raise RuntimeError(
                f"Invalid agent name {agent_name!r}; must match ^[a-zA-Z0-9._-]{{1,64}}$."
            )
        if token != token.strip():
            raise RuntimeError(
                f"Token for agent {agent_name!r} must not contain leading or trailing whitespace."
            )
        if len(token) < MIN_TOKEN_LENGTH:
            raise RuntimeError(
                f"Token for agent {agent_name!r} must be at least {MIN_TOKEN_LENGTH} characters."
            )
        if token in seen_tokens:
            raise RuntimeError("Duplicate bearer tokens across agents are not allowed.")
        seen_tokens.add(token)
        entries.append((agent_name, token.encode("utf-8")))

    return tuple(entries)


def load_bearer_tokens(raw_value: str | None = None) -> tuple[tuple[str, bytes], ...]:
    """Parse and validate MCP_BEARER_TOKENS from environment or raw JSON string."""
    if raw_value is None:
        raw_value = os.environ.get("MCP_BEARER_TOKENS")
    if raw_value is None or not raw_value.strip():
        raise RuntimeError("MCP_BEARER_TOKENS environment variable must be set and non-empty.")

    try:
        parsed = json.loads(raw_value)
    except json.JSONDecodeError:
        raise RuntimeError("MCP_BEARER_TOKENS must contain valid JSON.") from None

    if not isinstance(parsed, dict):
        raise RuntimeError(
            "MCP_BEARER_TOKENS must be a non-empty JSON object mapping agent names to tokens."
        )

    return _validate_token_mapping(parsed)


def load_upstream_config(
    upstream_url: str | None = None,
    health_check_timeout: float | None = None,
) -> tuple[str, str, int, float]:
    """Validate and return (base_url, host, port, health_check_timeout)."""
    raw_url = (
        upstream_url
        if upstream_url is not None
        else os.environ.get("UPSTREAM_URL", DEFAULT_UPSTREAM_URL)
    ).strip()
    parsed = urlsplit(raw_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise RuntimeError(f"Invalid UPSTREAM_URL: {raw_url!r}")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    base_url = raw_url.rstrip("/")

    if health_check_timeout is None:
        raw_timeout = os.environ.get("HEALTH_CHECK_TIMEOUT", str(DEFAULT_HEALTH_CHECK_TIMEOUT))
        try:
            timeout = float(raw_timeout)
        except ValueError:
            raise RuntimeError("HEALTH_CHECK_TIMEOUT must be a positive number.") from None
    else:
        timeout = float(health_check_timeout)

    if not math.isfinite(timeout) or timeout <= 0:
        raise RuntimeError("HEALTH_CHECK_TIMEOUT must be a positive finite number.")

    return base_url, parsed.hostname, port, timeout


def load_health_cache_ttl(health_cache_ttl: float | None = None) -> float:
    """Validate and return the health check readiness cache TTL in seconds."""
    if health_cache_ttl is None:
        raw_ttl = os.environ.get("HEALTH_CACHE_TTL", str(DEFAULT_HEALTH_CACHE_TTL))
        try:
            ttl = float(raw_ttl)
        except ValueError:
            raise RuntimeError("HEALTH_CACHE_TTL must be a non-negative finite number.") from None
    else:
        ttl = float(health_cache_ttl)

    if not math.isfinite(ttl) or ttl < 0:
        raise RuntimeError("HEALTH_CACHE_TTL must be a non-negative finite number.")

    return ttl


def load_max_request_body_bytes(max_request_body_bytes: int | None = None) -> int:
    """Parse and validate MAX_REQUEST_BODY_BYTES as a positive integer."""
    if max_request_body_bytes is None:
        raw_value = os.environ.get("MAX_REQUEST_BODY_BYTES")
        if raw_value is None:
            return DEFAULT_MAX_REQUEST_BODY_BYTES
        stripped = raw_value.strip()
        if not stripped:
            raise RuntimeError("MAX_REQUEST_BODY_BYTES must be a positive integer.")
        try:
            limit = int(stripped)
        except ValueError:
            raise RuntimeError("MAX_REQUEST_BODY_BYTES must be a positive integer.") from None
    else:
        if isinstance(max_request_body_bytes, bool) or not isinstance(max_request_body_bytes, int):
            raise RuntimeError("MAX_REQUEST_BODY_BYTES must be a positive integer.")
        limit = max_request_body_bytes

    if limit <= 0:
        raise RuntimeError("MAX_REQUEST_BODY_BYTES must be a positive integer.")

    return limit


def authenticate_request(
    request: Request,
    token_entries: tuple[tuple[str, bytes], ...],
) -> tuple[str | None, int]:
    """Authenticate Authorization: Bearer <token> in constant time across all agents."""
    auth_header = request.headers.get("authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        return None, 401

    provided = auth_header[len("Bearer ") :].strip()
    if not provided:
        return None, 401

    provided_bytes = provided.encode("utf-8")
    matched_agent: str | None = None
    # Always compare against every configured agent token without short-circuiting.
    for agent_name, expected_bytes in token_entries:
        if hmac.compare_digest(provided_bytes, expected_bytes):
            matched_agent = agent_name

    if matched_agent is None:
        return None, 403
    return matched_agent, 200


def _connection_header_tokens(headers: Headers | httpx.Headers) -> set[str]:
    """Extract additional hop-by-hop header names declared in Connection headers."""
    values = (
        headers.get_list("connection", split_commas=True)
        if isinstance(headers, httpx.Headers)
        else headers.getlist("connection")
    )
    extra: set[str] = set()
    for val in values:
        for item in val.split(","):
            name = item.strip().lower()
            if name:
                extra.add(name)
    return extra


def _filter_request_headers(headers: Headers) -> list[tuple[str, str]]:
    """Strip host, authorization, content-length, and hop-by-hop headers for upstream."""
    strip = REQUEST_STRIP_HEADERS | _connection_header_tokens(headers)
    return [(k, v) for k, v in headers.items() if k.lower() not in strip]


def _filter_response_headers(headers: httpx.Headers) -> dict[str, str]:
    """Strip hop-by-hop headers from upstream response before forwarding to client."""
    strip = HOP_BY_HOP_HEADERS | _connection_header_tokens(headers)
    return {k: v for k, v in headers.items() if k.lower() not in strip}


async def check_upstream_tcp(host: str, port: int, timeout: float) -> bool:
    """Perform a lightweight TCP connect check against the upstream host/port."""
    writer: asyncio.StreamWriter | None = None
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=timeout,
        )
        return True
    except (OSError, TimeoutError):
        return False
    finally:
        if writer is not None:
            writer.close()
            wait_closed = getattr(writer, "wait_closed", None)
            if callable(wait_closed):
                with contextlib.suppress(Exception):
                    res = wait_closed()
                    if inspect.isawaitable(res):
                        await res


class _ClosingStreamingResponse(StreamingResponse):
    """StreamingResponse that guarantees upstream httpx.Response is closed on any exit."""

    def __init__(self, *args: Any, upstream_resp: httpx.Response, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._upstream_resp = upstream_resp

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            await self._upstream_resp.aclose()


def _consume_task_exception(task: asyncio.Task[bool]) -> None:
    """Retrieve task exception if all shielded callers disconnected before failure."""
    if not task.cancelled():
        task.exception()


def create_app(
    bearer_tokens: Mapping[str, str] | None = None,
    upstream_url: str | None = None,
    health_check_timeout: float | None = None,
    health_cache_ttl: float | None = None,
    max_request_body_bytes: int | None = None,
) -> Starlette:
    """Create and validate the fail-closed Starlette streaming proxy application."""
    token_entries = (
        _validate_token_mapping(bearer_tokens)
        if bearer_tokens is not None
        else load_bearer_tokens()
    )
    base_url, upstream_host, upstream_port, check_timeout = load_upstream_config(
        upstream_url=upstream_url,
        health_check_timeout=health_check_timeout,
    )
    cache_ttl = load_health_cache_ttl(health_cache_ttl=health_cache_ttl)
    max_body_bytes = load_max_request_body_bytes(max_request_body_bytes)

    cached_ready: bool | None = None
    cached_expires_at = 0.0
    inflight_probe: asyncio.Task[bool] | None = None

    async def _run_probe() -> bool:
        nonlocal cached_ready, cached_expires_at, inflight_probe
        try:
            is_ready = await check_upstream_tcp(upstream_host, upstream_port, check_timeout)
            if cache_ttl > 0:
                cached_ready = is_ready
                cached_expires_at = time.monotonic() + cache_ttl
            return is_ready
        finally:
            if inflight_probe is asyncio.current_task():
                inflight_probe = None

    @asynccontextmanager
    async def lifespan(starlette_app: Starlette) -> AsyncIterator[None]:
        upstream_timeout = httpx.Timeout(
            connect=DEFAULT_UPSTREAM_CONNECT_TIMEOUT,
            write=DEFAULT_UPSTREAM_WRITE_TIMEOUT,
            pool=DEFAULT_UPSTREAM_POOL_TIMEOUT,
            read=None,
        )
        async with httpx.AsyncClient(base_url=base_url, timeout=upstream_timeout) as client:
            starlette_app.state.http_client = client
            try:
                yield
            finally:
                if inflight_probe is not None and not inflight_probe.done():
                    inflight_probe.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await inflight_probe

    async def health(_: Request) -> JSONResponse:
        nonlocal inflight_probe
        if cached_ready is not None and time.monotonic() < cached_expires_at:
            is_ready = cached_ready
        else:
            if inflight_probe is None or inflight_probe.done():
                inflight_probe = asyncio.create_task(_run_probe())
                inflight_probe.add_done_callback(_consume_task_exception)
            is_ready = await asyncio.shield(inflight_probe)
        if not is_ready:
            return JSONResponse({"status": "starting"}, status_code=503)
        return JSONResponse({"status": "ok"}, status_code=200)

    async def proxy_mcp(request: Request) -> Response:
        agent_name, auth_status = authenticate_request(request, token_entries)
        if agent_name is None:
            if auth_status == 401:
                audit_logger.warning(
                    "auth_rejected agent=unknown method=%s path=%s status=401",
                    request.method,
                    request.url.path,
                )
                return JSONResponse(
                    {"error": "Unauthorized"},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                )
            audit_logger.warning(
                "auth_rejected agent=unknown method=%s path=%s status=403",
                request.method,
                request.url.path,
            )
            return JSONResponse({"error": "Forbidden"}, status_code=403)

        def _payload_too_large() -> JSONResponse:
            audit_logger.warning(
                "mcp_request agent=%s method=%s path=%s status=413",
                agent_name,
                request.method,
                request.url.path,
            )
            return JSONResponse({"error": "Payload Too Large"}, status_code=413)

        for raw_cl in request.headers.getlist("content-length"):
            try:
                content_length = int(raw_cl.strip())
            except ValueError:
                continue
            if content_length > max_body_bytes:
                return _payload_too_large()

        body_chunks: list[bytes] = []
        total_bytes = 0
        async for chunk in request.stream():
            total_bytes += len(chunk)
            if total_bytes > max_body_bytes:
                return _payload_too_large()
            body_chunks.append(chunk)
        body = b"".join(body_chunks)

        client: httpx.AsyncClient = request.app.state.http_client
        target = request.url.path
        if request.url.query:
            target = f"{target}?{request.url.query}"

        req_headers = _filter_request_headers(request.headers)
        upstream_req = client.build_request(
            method=request.method,
            url=target,
            headers=req_headers,
            content=body,
        )

        try:
            upstream_resp = await client.send(upstream_req, stream=True)
        except httpx.PoolTimeout:
            audit_logger.warning(
                "mcp_request agent=%s method=%s path=%s status=503 reason=pool_timeout",
                agent_name,
                request.method,
                request.url.path,
            )
            return JSONResponse(
                {"error": "Upstream connection pool exhausted"},
                status_code=503,
            )
        except httpx.RequestError:
            audit_logger.warning(
                "mcp_request agent=%s method=%s path=%s status=502",
                agent_name,
                request.method,
                request.url.path,
            )
            return JSONResponse({"error": "Upstream unavailable"}, status_code=502)

        try:
            resp_headers = _filter_response_headers(upstream_resp.headers)
        except Exception:
            await upstream_resp.aclose()
            raise

        audit_logger.info(
            "mcp_request agent=%s method=%s path=%s status=%d",
            agent_name,
            request.method,
            request.url.path,
            upstream_resp.status_code,
        )

        async def _stream_body() -> AsyncIterator[bytes]:
            try:
                async for chunk in upstream_resp.aiter_raw():
                    yield chunk
            finally:
                await upstream_resp.aclose()

        return _ClosingStreamingResponse(
            _stream_body(),
            status_code=upstream_resp.status_code,
            headers=resp_headers,
            upstream_resp=upstream_resp,
        )

    return Starlette(
        lifespan=lifespan,
        routes=[
            Route("/health", health, methods=["GET"]),
            Route("/mcp", proxy_mcp, methods=["GET", "POST", "DELETE"]),
        ],
    )


def _create_default_app() -> Starlette:
    """Create module-level ASGI app, deferring RuntimeError to lifespan if env is invalid."""
    try:
        return create_app()
    except RuntimeError:
        # Allow test imports without MCP_BEARER_TOKENS set, while still failing
        # closed during ASGI startup/requests (e.g. `uvicorn src.auth_proxy:app`).
        @asynccontextmanager
        async def _fail_closed_lifespan(_: Starlette) -> AsyncIterator[None]:
            load_bearer_tokens()
            load_upstream_config()
            load_health_cache_ttl()
            load_max_request_body_bytes()
            yield

        async def _fail_closed_endpoint(_: Request) -> Response:
            load_bearer_tokens()
            load_upstream_config()
            load_health_cache_ttl()
            load_max_request_body_bytes()
            raise RuntimeError("Proxy misconfigured.")

        return Starlette(
            lifespan=_fail_closed_lifespan,
            routes=[
                Route("/health", _fail_closed_endpoint, methods=["GET"]),
                Route("/mcp", _fail_closed_endpoint, methods=["GET", "POST", "DELETE"]),
            ],
        )


app = _create_default_app()


def _configure_logging(token_entries: tuple[tuple[str, bytes], ...]) -> None:
    """Configure clean stdout logging and attach secret scrubbing filters."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    tokens = tuple(tok_bytes.decode("utf-8") for _, tok_bytes in token_entries)
    scrub_filter = _SecretScrubFilter(tokens)
    audit_logger.addFilter(scrub_filter)
    logging.getLogger("uvicorn").addFilter(scrub_filter)
    logging.getLogger("uvicorn.error").addFilter(scrub_filter)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


def main() -> None:
    """Validate configuration fail-closed and start the Uvicorn ASGI server."""
    token_entries = load_bearer_tokens()
    _configure_logging(token_entries)
    asgi_app = create_app()
    port = int(os.environ.get("PORT", "8080"))
    uvicorn.run(
        asgi_app,
        host="0.0.0.0",
        port=port,
        access_log=False,
    )


if __name__ == "__main__":
    main()
