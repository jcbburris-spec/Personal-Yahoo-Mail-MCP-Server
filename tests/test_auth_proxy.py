"""Unit and streaming tests for src/auth_proxy.py."""

from __future__ import annotations

import asyncio
import hmac
import http.client
import importlib
import json
import logging
import socket
import threading
import time
from collections.abc import AsyncIterator
from contextlib import suppress

import httpx
import pytest
import uvicorn
from starlette.testclient import TestClient

from src import auth_proxy
from src.auth_proxy import (
    DEFAULT_MAX_REQUEST_BODY_BYTES,
    _ClosingStreamingResponse,
    _SecretScrubFilter,
    create_app,
    load_bearer_tokens,
    load_health_cache_ttl,
    load_max_request_body_bytes,
    load_upstream_config,
)

TOKEN_ALPHA = "a" * 64
TOKEN_BETA = "b" * 64
TOKEN_GAMMA = "c" * 64


class _AsyncBytesStream(httpx.AsyncByteStream):
    """Minimal AsyncByteStream so MockTransport responses support aiter_raw()."""

    def __init__(self, data: bytes) -> None:
        self._data = data

    async def __aiter__(self) -> AsyncIterator[bytes]:
        if self._data:
            yield self._data

    async def aclose(self) -> None:
        return None


def _async_json_response(
    status_code: int,
    payload: object,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    merged_headers = {"Content-Type": "application/json"}
    if headers:
        merged_headers.update(headers)
    return httpx.Response(
        status_code,
        headers=merged_headers,
        stream=_AsyncBytesStream(json.dumps(payload).encode("utf-8")),
    )


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _make_mock_app(
    handler,
    *,
    tokens: dict[str, str] | None = None,
    monkeypatch: pytest.MonkeyPatch,
    upstream_url: str = "http://127.0.0.1:9557",
    max_request_body_bytes: int | None = None,
):
    """Create proxy app whose lifespan AsyncClient uses an httpx.MockTransport."""
    transport = httpx.MockTransport(handler)
    real_async_client = httpx.AsyncClient

    def _mock_client(*args, **kwargs):
        kwargs["transport"] = transport
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(auth_proxy.httpx, "AsyncClient", _mock_client)
    return create_app(
        bearer_tokens=tokens or {"agent_alpha": TOKEN_ALPHA, "agent_beta": TOKEN_BETA},
        upstream_url=upstream_url,
        health_check_timeout=0.5,
        max_request_body_bytes=max_request_body_bytes,
    )


class TestStartupFailClosedConfig:
    """Verify MCP_BEARER_TOKENS and upstream config fail closed on invalid input."""

    def test_missing_env_raises_runtime_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("MCP_BEARER_TOKENS", raising=False)
        with pytest.raises(RuntimeError, match="MCP_BEARER_TOKENS"):
            load_bearer_tokens()
        with pytest.raises(RuntimeError):
            create_app()

    @pytest.mark.parametrize("raw", ["", "   ", "\n\t"])
    def test_blank_env_raises_runtime_error(
        self, monkeypatch: pytest.MonkeyPatch, raw: str
    ) -> None:
        monkeypatch.setenv("MCP_BEARER_TOKENS", raw)
        with pytest.raises(RuntimeError):
            load_bearer_tokens()

    def test_invalid_json_raises_runtime_error_without_secret_leak(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        secret_like = "super_secret_partial_token_value_123456"
        monkeypatch.setenv("MCP_BEARER_TOKENS", f'{{"agent": "{secret_like}')
        with pytest.raises(RuntimeError) as exc_info:
            load_bearer_tokens()
        assert secret_like not in str(exc_info.value)

    @pytest.mark.parametrize(
        "payload",
        [
            [],
            "not-a-dict",
            123,
            {},
            {"agent_alpha": 12345678901234567890123456789012},
            {"agent_alpha": None},
        ],
    )
    def test_non_dict_or_empty_or_non_string_values_rejected(self, payload) -> None:
        with pytest.raises(RuntimeError):
            load_bearer_tokens(json.dumps(payload))

    @pytest.mark.parametrize(
        "bad_name",
        [
            "",
            "agent alpha",
            "agent/alpha",
            "agent:alpha",
            "agent@alpha",
            "agent_alpha\n",
            "a" * 65,
        ],
    )
    def test_invalid_agent_name_rejected(self, bad_name: str) -> None:
        with pytest.raises(RuntimeError, match="Invalid agent name"):
            load_bearer_tokens(json.dumps({bad_name: TOKEN_ALPHA}))

    @pytest.mark.parametrize(
        "valid_name",
        [
            "a",
            "agent_alpha",
            "agent-1.prod",
            "A" * 64,
        ],
    )
    def test_valid_agent_name_accepted(self, valid_name: str) -> None:
        entries = load_bearer_tokens(json.dumps({valid_name: TOKEN_ALPHA}))
        assert entries == ((valid_name, TOKEN_ALPHA.encode("utf-8")),)

    def test_short_token_rejected_without_leaking_token(self) -> None:
        short_tok = "x" * 31
        with pytest.raises(RuntimeError, match="at least 32") as exc_info:
            load_bearer_tokens(json.dumps({"agent_alpha": short_tok}))
        assert short_tok not in str(exc_info.value)

    @pytest.mark.parametrize(
        "ws_token",
        [
            f" {TOKEN_ALPHA}",
            f"{TOKEN_ALPHA} ",
            f"{TOKEN_ALPHA}\n",
            f"\t{TOKEN_ALPHA}",
        ],
    )
    def test_token_with_leading_or_trailing_whitespace_rejected(self, ws_token: str) -> None:
        with pytest.raises(RuntimeError, match="whitespace"):
            load_bearer_tokens(json.dumps({"agent_alpha": ws_token}))

    def test_duplicate_tokens_across_agents_rejected(self) -> None:
        with pytest.raises(RuntimeError, match="Duplicate"):
            load_bearer_tokens(json.dumps({"agent_alpha": TOKEN_ALPHA, "agent_beta": TOKEN_ALPHA}))

    def test_module_level_app_fails_closed_when_env_missing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("MCP_BEARER_TOKENS", raising=False)
        reloaded = importlib.reload(auth_proxy)
        with pytest.raises(RuntimeError), TestClient(reloaded.app):
            pass

    @pytest.mark.parametrize(
        "bad_url",
        [
            "",
            "ftp://127.0.0.1:9557",
            "127.0.0.1:9557",
            "http://",
        ],
    )
    def test_invalid_upstream_url_rejected(self, bad_url: str) -> None:
        with pytest.raises(RuntimeError, match="UPSTREAM_URL"):
            load_upstream_config(upstream_url=bad_url)

    @pytest.mark.parametrize("bad_timeout", ["0", "-1", "nan", "inf", "abc"])
    def test_invalid_health_timeout_rejected(
        self, monkeypatch: pytest.MonkeyPatch, bad_timeout: str
    ) -> None:
        monkeypatch.setenv("HEALTH_CHECK_TIMEOUT", bad_timeout)
        with pytest.raises(RuntimeError, match="HEALTH_CHECK_TIMEOUT"):
            load_upstream_config()

    def test_default_max_request_body_bytes(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("MAX_REQUEST_BODY_BYTES", raising=False)
        assert load_max_request_body_bytes() == DEFAULT_MAX_REQUEST_BODY_BYTES == 1_048_576

    def test_valid_max_request_body_bytes(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("MAX_REQUEST_BODY_BYTES", " 2048 ")
        assert load_max_request_body_bytes() == 2048
        assert load_max_request_body_bytes(512) == 512

    @pytest.mark.parametrize("bad_limit", ["", "   ", "0", "-1", "-100", "1.5", "abc", "true"])
    def test_invalid_max_request_body_bytes_env_rejected(
        self, monkeypatch: pytest.MonkeyPatch, bad_limit: str
    ) -> None:
        monkeypatch.setenv("MAX_REQUEST_BODY_BYTES", bad_limit)
        with pytest.raises(RuntimeError, match="MAX_REQUEST_BODY_BYTES"):
            load_max_request_body_bytes()
        with pytest.raises(RuntimeError, match="MAX_REQUEST_BODY_BYTES"):
            create_app(bearer_tokens={"agent_alpha": TOKEN_ALPHA})

    @pytest.mark.parametrize("bad_limit", [0, -1, True, False])
    def test_invalid_max_request_body_bytes_arg_rejected(self, bad_limit: int) -> None:
        with pytest.raises(RuntimeError, match="MAX_REQUEST_BODY_BYTES"):
            load_max_request_body_bytes(bad_limit)
        with pytest.raises(RuntimeError, match="MAX_REQUEST_BODY_BYTES"):
            create_app(
                bearer_tokens={"agent_alpha": TOKEN_ALPHA},
                max_request_body_bytes=bad_limit,
            )

    def test_module_level_app_fails_closed_when_max_body_bytes_invalid(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("MCP_BEARER_TOKENS", json.dumps({"agent_alpha": TOKEN_ALPHA}))
        monkeypatch.setenv("MAX_REQUEST_BODY_BYTES", "not-an-int")
        reloaded = importlib.reload(auth_proxy)
        with pytest.raises(RuntimeError, match="MAX_REQUEST_BODY_BYTES"), TestClient(reloaded.app):
            pass

    @pytest.mark.parametrize("bad_ttl", ["-0.1", "-1", "nan", "inf", "abc"])
    def test_invalid_health_cache_ttl_rejected(
        self, monkeypatch: pytest.MonkeyPatch, bad_ttl: str
    ) -> None:
        monkeypatch.setenv("HEALTH_CACHE_TTL", bad_ttl)
        with pytest.raises(RuntimeError, match="HEALTH_CACHE_TTL"):
            load_health_cache_ttl()

    @pytest.mark.parametrize(("raw_ttl", "expected"), [("0", 0.0), ("0.5", 0.5), ("1.0", 1.0)])
    def test_valid_health_cache_ttl_accepted(
        self, monkeypatch: pytest.MonkeyPatch, raw_ttl: str, expected: float
    ) -> None:
        monkeypatch.setenv("HEALTH_CACHE_TTL", raw_ttl)
        assert load_health_cache_ttl() == expected

    def test_module_level_app_fails_closed_when_health_cache_ttl_invalid(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("MCP_BEARER_TOKENS", json.dumps({"agent_alpha": TOKEN_ALPHA}))
        monkeypatch.setenv("HEALTH_CACHE_TTL", "not-a-float")
        reloaded = importlib.reload(auth_proxy)
        with pytest.raises(RuntimeError, match="HEALTH_CACHE_TTL"), TestClient(reloaded.app):
            pass


class TestHealthEndpoint:
    """Verify GET /health unauthenticated readiness checks."""

    def test_health_returns_200_when_upstream_tcp_reachable(self) -> None:
        async def _run() -> None:
            server = await asyncio.start_server(
                lambda r, w: w.close(),
                host="127.0.0.1",
                port=0,
            )
            port = server.sockets[0].getsockname()[1]
            try:
                app = create_app(
                    bearer_tokens={"agent_alpha": TOKEN_ALPHA},
                    upstream_url=f"http://127.0.0.1:{port}",
                    health_check_timeout=1.0,
                )
                async with app.router.lifespan_context(app):
                    transport = httpx.ASGITransport(app=app)
                    async with httpx.AsyncClient(
                        transport=transport, base_url="http://testserver"
                    ) as client:
                        resp = await client.get("/health")
                        assert resp.status_code == 200
                        assert resp.json() == {"status": "ok"}
            finally:
                server.close()
                await server.wait_closed()

        asyncio.run(_run())

    def test_health_returns_503_when_upstream_unreachable(self) -> None:
        closed_port = _free_tcp_port()
        app = create_app(
            bearer_tokens={"agent_alpha": TOKEN_ALPHA},
            upstream_url=f"http://127.0.0.1:{closed_port}",
            health_check_timeout=0.2,
        )
        with TestClient(app) as client:
            resp = client.get("/health")
            assert resp.status_code == 503
            assert resp.json() == {"status": "starting"}

    def test_health_returns_503_on_timeout(self, monkeypatch: pytest.MonkeyPatch) -> None:
        async def _hang(*args, **kwargs):
            await asyncio.sleep(5.0)

        monkeypatch.setattr(auth_proxy.asyncio, "open_connection", _hang)
        app = create_app(
            bearer_tokens={"agent_alpha": TOKEN_ALPHA},
            upstream_url="http://127.0.0.1:9557",
            health_check_timeout=0.05,
        )
        with TestClient(app) as client:
            resp = client.get("/health")
            assert resp.status_code == 503
            assert resp.json() == {"status": "starting"}

    def test_health_coalesces_20_concurrent_requests_to_single_tcp_connection(self) -> None:
        async def _run() -> None:
            total_conns = 0

            async def _on_connect(
                _reader: asyncio.StreamReader, writer: asyncio.StreamWriter
            ) -> None:
                nonlocal total_conns
                total_conns += 1
                writer.close()
                with suppress(Exception):
                    await writer.wait_closed()

            server = await asyncio.start_server(_on_connect, host="127.0.0.1", port=0)
            port = server.sockets[0].getsockname()[1]
            try:
                app = create_app(
                    bearer_tokens={"agent_alpha": TOKEN_ALPHA},
                    upstream_url=f"http://127.0.0.1:{port}",
                    health_check_timeout=1.0,
                    health_cache_ttl=1.0,
                )
                async with app.router.lifespan_context(app):
                    transport = httpx.ASGITransport(app=app)
                    async with httpx.AsyncClient(
                        transport=transport, base_url="http://testserver"
                    ) as client:
                        responses = await asyncio.gather(
                            *(client.get("/health") for _ in range(20))
                        )
                        assert len(responses) == 20
                        assert all(r.status_code == 200 for r in responses)
                        assert all(r.json() == {"status": "ok"} for r in responses)
                        assert total_conns == 1
            finally:
                server.close()
                await server.wait_closed()

        asyncio.run(_run())

    def test_health_cache_expires_after_ttl(self, monkeypatch: pytest.MonkeyPatch) -> None:
        now = 100.0
        probe_calls = 0

        monkeypatch.setattr(auth_proxy.time, "monotonic", lambda: now)

        async def _fake_probe(host: str, port: int, timeout: float) -> bool:
            nonlocal probe_calls
            probe_calls += 1
            return True

        monkeypatch.setattr(auth_proxy, "check_upstream_tcp", _fake_probe)

        app = create_app(
            bearer_tokens={"agent_alpha": TOKEN_ALPHA},
            upstream_url="http://127.0.0.1:9557",
            health_check_timeout=0.5,
            health_cache_ttl=1.0,
        )
        with TestClient(app) as client:
            assert client.get("/health").status_code == 200
            assert probe_calls == 1

            # Still within TTL: served from cache without another probe.
            now = 100.9
            assert client.get("/health").status_code == 200
            assert probe_calls == 1

            # Past TTL: triggers a fresh upstream probe.
            now = 101.0
            assert client.get("/health").status_code == 200
            assert probe_calls == 2

    def test_health_transitions_from_503_to_200_after_cache_expires(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        now = 200.0
        upstream_ready = False
        probe_calls = 0

        monkeypatch.setattr(auth_proxy.time, "monotonic", lambda: now)

        async def _fake_probe(host: str, port: int, timeout: float) -> bool:
            nonlocal probe_calls
            probe_calls += 1
            return upstream_ready

        monkeypatch.setattr(auth_proxy, "check_upstream_tcp", _fake_probe)

        app = create_app(
            bearer_tokens={"agent_alpha": TOKEN_ALPHA},
            upstream_url="http://127.0.0.1:9557",
            health_check_timeout=0.5,
            health_cache_ttl=0.5,
        )
        with TestClient(app) as client:
            r1 = client.get("/health")
            assert r1.status_code == 503
            assert r1.json() == {"status": "starting"}
            assert probe_calls == 1

            # Upstream becomes ready, but cached 503 is still valid before TTL expiry.
            upstream_ready = True
            now = 200.25
            r2 = client.get("/health")
            assert r2.status_code == 503
            assert probe_calls == 1

            # Once TTL expires, proxy re-probes and transitions to 200.
            now = 200.5
            r3 = client.get("/health")
            assert r3.status_code == 200
            assert r3.json() == {"status": "ok"}
            assert probe_calls == 2

    def test_health_caller_cancellation_does_not_cancel_shared_probe(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def _run() -> None:
            probe_started = asyncio.Event()
            release_probe = asyncio.Event()
            probe_calls = 0

            async def _slow_probe(host: str, port: int, timeout: float) -> bool:
                nonlocal probe_calls
                probe_calls += 1
                probe_started.set()
                await release_probe.wait()
                return True

            monkeypatch.setattr(auth_proxy, "check_upstream_tcp", _slow_probe)
            app = create_app(
                bearer_tokens={"agent_alpha": TOKEN_ALPHA},
                upstream_url="http://127.0.0.1:9557",
                health_check_timeout=1.0,
                health_cache_ttl=1.0,
            )
            async with app.router.lifespan_context(app):
                transport = httpx.ASGITransport(app=app)
                async with httpx.AsyncClient(
                    transport=transport, base_url="http://testserver"
                ) as client:
                    req1 = asyncio.create_task(client.get("/health"))
                    await asyncio.wait_for(probe_started.wait(), timeout=2.0)
                    req2 = asyncio.create_task(client.get("/health"))
                    await asyncio.sleep(0)

                    # Cancel the first caller while the shared probe is still in flight.
                    req1.cancel()
                    with suppress(asyncio.CancelledError):
                        await req1

                    release_probe.set()
                    resp2 = await asyncio.wait_for(req2, timeout=2.0)
                    assert resp2.status_code == 200
                    assert resp2.json() == {"status": "ok"}
                    assert probe_calls == 1

        asyncio.run(_run())

    def test_health_unexpected_probe_error_clears_inflight_state(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls = 0

        async def _flaky_probe(host: str, port: int, timeout: float) -> bool:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("unexpected probe error")
            return True

        monkeypatch.setattr(auth_proxy, "check_upstream_tcp", _flaky_probe)
        app = create_app(
            bearer_tokens={"agent_alpha": TOKEN_ALPHA},
            upstream_url="http://127.0.0.1:9557",
            health_check_timeout=0.5,
            health_cache_ttl=1.0,
        )
        with TestClient(app, raise_server_exceptions=False) as client:
            r1 = client.get("/health")
            assert r1.status_code == 500

            r2 = client.get("/health")
            assert r2.status_code == 200
            assert r2.json() == {"status": "ok"}
            assert calls == 2

    def test_health_lifespan_shutdown_cancels_inflight_probe(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def _run() -> None:
            probe_started = asyncio.Event()
            probe_cancelled = asyncio.Event()

            async def _hanging_probe(host: str, port: int, timeout: float) -> bool:
                probe_started.set()
                try:
                    await asyncio.sleep(10.0)
                except asyncio.CancelledError:
                    probe_cancelled.set()
                    raise
                return True

            monkeypatch.setattr(auth_proxy, "check_upstream_tcp", _hanging_probe)
            app = create_app(
                bearer_tokens={"agent_alpha": TOKEN_ALPHA},
                upstream_url="http://127.0.0.1:9557",
                health_check_timeout=10.0,
                health_cache_ttl=1.0,
            )
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://testserver"
            ) as client:
                async with app.router.lifespan_context(app):
                    req = asyncio.create_task(client.get("/health"))
                    await asyncio.wait_for(probe_started.wait(), timeout=2.0)
                    req.cancel()
                    with suppress(asyncio.CancelledError):
                        await req

                assert probe_cancelled.is_set()

        asyncio.run(_run())


class TestBearerAuthenticationAndAuditLogging:
    """Verify 401/403 responses, constant-time full scan, and audit logging hygiene."""

    @pytest.mark.parametrize(
        "headers",
        [
            {},
            {"Authorization": ""},
            {"Authorization": "Basic dXNlcjpwYXNz"},
            {"Authorization": "Bearer"},
            {"Authorization": "Bearer    "},
            {"Authorization": "bearer " + TOKEN_ALPHA},
        ],
    )
    def test_missing_or_malformed_auth_returns_401_with_www_authenticate(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, headers: dict
    ) -> None:
        called = False

        def _handler(_: httpx.Request) -> httpx.Response:
            nonlocal called
            called = True
            return _async_json_response(200, {"ok": True})

        app = _make_mock_app(_handler, monkeypatch=monkeypatch)
        with caplog.at_level(logging.INFO, logger="auth_proxy.audit"), TestClient(app) as client:
            resp = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1})

        assert resp.status_code == 401
        assert resp.headers.get("www-authenticate") == "Bearer"
        assert not called
        assert any("status=401" in rec.message for rec in caplog.records)

    def test_wrong_token_returns_403_and_never_logs_token(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        wrong_token = "z" * 64
        app = _make_mock_app(
            lambda _: _async_json_response(200, {"ok": True}), monkeypatch=monkeypatch
        )

        with caplog.at_level(logging.INFO, logger="auth_proxy.audit"), TestClient(app) as client:
            resp = client.post(
                "/mcp",
                headers={"Authorization": f"Bearer {wrong_token}"},
                json={"jsonrpc": "2.0", "id": 1},
            )

        assert resp.status_code == 403
        log_text = "\n".join(rec.getMessage() for rec in caplog.records)
        assert "status=403" in log_text
        assert wrong_token not in log_text
        assert TOKEN_ALPHA not in log_text
        assert TOKEN_BETA not in log_text

    def test_constant_time_compares_all_agents_without_short_circuit(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        compare_calls = 0
        real_compare = hmac.compare_digest

        def _counting_compare(a: bytes, b: bytes) -> bool:
            nonlocal compare_calls
            compare_calls += 1
            return real_compare(a, b)

        monkeypatch.setattr(auth_proxy.hmac, "compare_digest", _counting_compare)
        tokens = {
            "agent_first": TOKEN_ALPHA,
            "agent_second": TOKEN_BETA,
            "agent_third": TOKEN_GAMMA,
        }
        app = _make_mock_app(
            lambda _: _async_json_response(200, {"ok": True}),
            tokens=tokens,
            monkeypatch=monkeypatch,
        )

        with TestClient(app) as client:
            # First agent matches: must still compare all 3 entries.
            compare_calls = 0
            r1 = client.post("/mcp", headers={"Authorization": f"Bearer {TOKEN_ALPHA}"})
            assert r1.status_code == 200
            assert compare_calls == 3

            # Last agent matches: compares all 3 entries.
            compare_calls = 0
            r3 = client.post("/mcp", headers={"Authorization": f"Bearer {TOKEN_GAMMA}"})
            assert r3.status_code == 200
            assert compare_calls == 3

            # Invalid token: compares all 3 entries.
            compare_calls = 0
            r_bad = client.post("/mcp", headers={"Authorization": f"Bearer {'d' * 64}"})
            assert r_bad.status_code == 403
            assert compare_calls == 3

    def test_multi_agent_audit_logging_records_agent_never_secrets(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        app = _make_mock_app(
            lambda _: _async_json_response(200, {"result": "ok"}),
            tokens={"agent_alpha": TOKEN_ALPHA, "agent_beta": TOKEN_BETA},
            monkeypatch=monkeypatch,
        )

        with caplog.at_level(logging.INFO, logger="auth_proxy.audit"), TestClient(app) as client:
            r1 = client.post("/mcp", headers={"Authorization": f"Bearer {TOKEN_ALPHA}"})
            r2 = client.get("/mcp", headers={"Authorization": f"Bearer {TOKEN_BETA}"})

        assert r1.status_code == 200
        assert r2.status_code == 200

        messages = [rec.getMessage() for rec in caplog.records]
        assert any(
            "agent=agent_alpha" in m
            and "method=POST" in m
            and "path=/mcp" in m
            and "status=200" in m
            for m in messages
        )
        assert any(
            "agent=agent_beta" in m
            and "method=GET" in m
            and "path=/mcp" in m
            and "status=200" in m
            for m in messages
        )
        combined = "\n".join(messages)
        assert TOKEN_ALPHA not in combined
        assert TOKEN_BETA not in combined
        assert "Bearer" not in combined

    def test_secret_scrub_filter_redacts_tokens(self) -> None:
        scrub = _SecretScrubFilter((TOKEN_ALPHA,))
        rec = logging.LogRecord(
            name="test",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="Header Authorization: Bearer %s leaked %s",
            args=("some_secret_value", TOKEN_ALPHA),
            exc_info=None,
        )
        assert scrub.filter(rec)
        rendered = rec.getMessage()
        assert "some_secret_value" not in rendered
        assert TOKEN_ALPHA not in rendered
        assert "[REDACTED]" in rendered


class TestUpstreamStreamingProxy:
    """Verify /mcp GET/POST/DELETE streaming, header/query handling, cleanup, and 502s."""

    @pytest.mark.parametrize("method", ["GET", "POST", "DELETE"])
    def test_methods_query_preservation_and_header_stripping(
        self, monkeypatch: pytest.MonkeyPatch, method: str
    ) -> None:
        captured: dict[str, object] = {}

        def _handler(request: httpx.Request) -> httpx.Response:
            captured["method"] = request.method
            captured["url"] = str(request.url)
            captured["headers"] = dict(request.headers)
            captured["body"] = request.content
            return _async_json_response(
                200,
                {"method": request.method},
                headers={
                    "Mcp-Session-Id": "sess-123",
                    "Connection": "keep-alive, X-Hop-Resp",
                    "Keep-Alive": "timeout=5",
                    "Transfer-Encoding": "chunked",
                    "X-Hop-Resp": "drop-me",
                },
            )

        app = _make_mock_app(_handler, monkeypatch=monkeypatch)
        payload = b'{"jsonrpc":"2.0","method":"initialize","id":1}' if method == "POST" else b""

        with TestClient(app) as client:
            resp = client.request(
                method,
                "/mcp?sessionId=sess-123&mode=stream",
                headers={
                    "Authorization": f"Bearer {TOKEN_ALPHA}",
                    "Host": "evil.example.com",
                    "Connection": "keep-alive, X-Custom-Hop",
                    "Keep-Alive": "timeout=10",
                    "Proxy-Authenticate": "Basic",
                    "Proxy-Authorization": "Basic abc",
                    "TE": "trailers",
                    "Trailers": "X-Checksum",
                    "Upgrade": "websocket",
                    "X-Custom-Hop": "should-be-stripped",
                    "Mcp-Session-Id": "sess-123",
                    "Accept": "application/json, text/event-stream",
                },
                content=payload,
            )

        assert resp.status_code == 200
        assert resp.json() == {"method": method}
        assert resp.headers.get("mcp-session-id") == "sess-123"
        assert "x-hop-resp" not in resp.headers
        assert "keep-alive" not in resp.headers

        assert captured["method"] == method
        assert captured["url"] == "http://127.0.0.1:9557/mcp?sessionId=sess-123&mode=stream"
        assert captured["body"] == payload

        req_headers = {k.lower(): v for k, v in captured["headers"].items()}  # type: ignore[union-attr]
        assert req_headers["host"] == "127.0.0.1:9557"
        assert req_headers["mcp-session-id"] == "sess-123"
        # httpx manages its own upstream pool Connection header, never forwarding client's header.
        assert req_headers.get("connection") in (None, "keep-alive")
        for stripped in (
            "authorization",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "te",
            "trailers",
            "upgrade",
            "transfer-encoding",
            "x-custom-hop",
        ):
            assert stripped not in req_headers

    def test_streaming_sse_and_aclose_on_completion(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        closed_count = 0

        class _TrackedAsyncStream(httpx.AsyncByteStream):
            def __init__(self, chunks: list[bytes]) -> None:
                self._chunks = chunks

            async def __aiter__(self) -> AsyncIterator[bytes]:
                for chunk in self._chunks:
                    yield chunk

            async def aclose(self) -> None:
                nonlocal closed_count
                closed_count += 1

        def _handler(_: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                stream=_TrackedAsyncStream([b"data: one\n\n", b"data: two\n\n"]),
            )

        app = _make_mock_app(_handler, monkeypatch=monkeypatch)
        with TestClient(app) as client:
            resp = client.get("/mcp", headers={"Authorization": f"Bearer {TOKEN_ALPHA}"})

        assert resp.status_code == 200
        assert resp.content == b"data: one\n\ndata: two\n\n"
        assert closed_count >= 1

    def test_upstream_response_closed_on_client_disconnect_mid_stream(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        closed_event = asyncio.Event()

        class _SlowInfiniteStream(httpx.AsyncByteStream):
            async def __aiter__(self) -> AsyncIterator[bytes]:
                yield b"data: chunk1\n\n"
                await asyncio.sleep(10)
                yield b"data: chunk2\n\n"

            async def aclose(self) -> None:
                closed_event.set()

        def _handler(_: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                stream=_SlowInfiniteStream(),
            )

        app = _make_mock_app(_handler, monkeypatch=monkeypatch)

        async def _run() -> None:
            sent_messages: list[dict] = []
            first_body_sent = asyncio.Event()
            disconnect_allowed = asyncio.Event()
            body_sent = False

            async def _receive() -> dict:
                nonlocal body_sent
                if not body_sent:
                    body_sent = True
                    return {"type": "http.request", "body": b"", "more_body": False}
                await disconnect_allowed.wait()
                return {"type": "http.disconnect"}

            async def _send(message: dict) -> None:
                sent_messages.append(message)
                if message["type"] == "http.response.body" and message.get("body"):
                    first_body_sent.set()
                    disconnect_allowed.set()

            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "GET",
                "scheme": "http",
                "path": "/mcp",
                "raw_path": b"/mcp",
                "query_string": b"",
                "headers": [(b"authorization", f"Bearer {TOKEN_ALPHA}".encode())],
                "client": ("127.0.0.1", 12345),
                "server": ("127.0.0.1", 8080),
            }

            async with app.router.lifespan_context(app):
                task = asyncio.create_task(app(scope, _receive, _send))
                await asyncio.wait_for(first_body_sent.wait(), timeout=2.0)
                await asyncio.wait_for(task, timeout=2.0)

            assert closed_event.is_set()
            assert any(
                m.get("type") == "http.response.body" and b"chunk1" in m.get("body", b"")
                for m in sent_messages
            )

        asyncio.run(_run())

    def test_closing_streaming_response_closes_even_if_send_aborts_early(self) -> None:
        closed = False

        class _DummyResp:
            async def aclose(self) -> None:
                nonlocal closed
                closed = True

        async def _gen() -> AsyncIterator[bytes]:
            yield b"never-reached"

        async def _receive() -> dict:
            return {"type": "http.disconnect"}

        async def _failing_send(_: dict) -> None:
            raise RuntimeError("client vanished before headers")

        resp = _ClosingStreamingResponse(
            _gen(),
            status_code=200,
            upstream_resp=_DummyResp(),  # type: ignore[arg-type]
        )
        scope = {"type": "http", "method": "GET", "path": "/mcp", "headers": []}

        async def _run() -> None:
            with suppress(RuntimeError):
                await resp(scope, _receive, _failing_send)

        asyncio.run(_run())
        assert closed

    def test_upstream_connect_error_returns_502_cleanly(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        def _handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection refused", request=request)

        app = _make_mock_app(_handler, monkeypatch=monkeypatch)
        with caplog.at_level(logging.INFO, logger="auth_proxy.audit"), TestClient(app) as client:
            resp = client.post(
                "/mcp",
                headers={"Authorization": f"Bearer {TOKEN_ALPHA}"},
                json={"jsonrpc": "2.0", "id": 1},
            )

        assert resp.status_code == 502
        assert resp.json() == {"error": "Upstream unavailable"}
        assert "Traceback" not in resp.text
        assert TOKEN_ALPHA not in resp.text
        assert any(
            "agent=agent_alpha" in r.message and "status=502" in r.message
            for r in caplog.records
        )

    def test_upstream_client_uses_bounded_timeouts_with_infinite_read(self) -> None:
        app = create_app(
            bearer_tokens={"agent_alpha": TOKEN_ALPHA},
            upstream_url="http://127.0.0.1:9557",
            health_check_timeout=0.5,
        )

        async def _run() -> None:
            async with app.router.lifespan_context(app):
                timeout = app.state.http_client.timeout
                assert timeout == httpx.Timeout(connect=10.0, write=10.0, pool=5.0, read=None)
                assert timeout.connect == 10.0
                assert timeout.write == 10.0
                assert timeout.pool == 5.0
                assert timeout.read is None

        asyncio.run(_run())

    def test_upstream_pool_timeout_returns_503_and_logs_warning(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        def _handler(request: httpx.Request) -> httpx.Response:
            raise httpx.PoolTimeout("connection pool exhausted", request=request)

        app = _make_mock_app(_handler, monkeypatch=monkeypatch)
        with caplog.at_level(logging.INFO, logger="auth_proxy.audit"), TestClient(app) as client:
            resp = client.post(
                "/mcp",
                headers={"Authorization": f"Bearer {TOKEN_ALPHA}"},
                json={"jsonrpc": "2.0", "id": 1},
            )

        assert resp.status_code == 503
        assert resp.json() == {"error": "Upstream connection pool exhausted"}
        assert "Traceback" not in resp.text
        assert TOKEN_ALPHA not in resp.text
        assert any(
            r.levelno == logging.WARNING
            and "agent=agent_alpha" in r.message
            and "method=POST" in r.message
            and "path=/mcp" in r.message
            and "status=503" in r.message
            for r in caplog.records
        )

    def test_pool_saturation_fails_fast_with_503_while_health_stays_200(self) -> None:
        """Verify 100 SSE streams cause subsequent requests to fail with 503 within pool timeout."""

        async def _run() -> None:
            release_upstream = asyncio.Event()

            async def _upstream_sse(
                reader: asyncio.StreamReader, writer: asyncio.StreamWriter
            ) -> None:
                try:
                    await reader.readuntil(b"\r\n\r\n")
                    writer.write(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: text/event-stream\r\n"
                        b"Transfer-Encoding: chunked\r\n"
                        b"\r\n"
                        b"c\r\n"
                        b"data: open\n\n\r\n"
                    )
                    await writer.drain()
                    await release_upstream.wait()
                except (ConnectionError, asyncio.IncompleteReadError):
                    pass
                finally:
                    writer.close()
                    with suppress(Exception):
                        await writer.wait_closed()

            server = await asyncio.start_server(_upstream_sse, host="127.0.0.1", port=0)
            port = server.sockets[0].getsockname()[1]
            disconnect_streams = asyncio.Event()
            stream_tasks: list[asyncio.Task[None]] = []
            try:
                app = create_app(
                    bearer_tokens={"agent_alpha": TOKEN_ALPHA, "agent_beta": TOKEN_BETA},
                    upstream_url=f"http://127.0.0.1:{port}",
                    health_check_timeout=1.0,
                )
                async with app.router.lifespan_context(app):
                    ready_events: list[asyncio.Event] = []

                    for _ in range(100):
                        chunk_received = asyncio.Event()
                        ready_events.append(chunk_received)

                        async def _make_stream(
                            evt: asyncio.Event = chunk_received,
                        ) -> None:
                            sent_req = False

                            async def _receive() -> dict[str, object]:
                                nonlocal sent_req
                                if not sent_req:
                                    sent_req = True
                                    return {
                                        "type": "http.request",
                                        "body": b"",
                                        "more_body": False,
                                    }
                                await disconnect_streams.wait()
                                return {"type": "http.disconnect"}

                            async def _send(message: dict[str, object]) -> None:
                                if (
                                    message.get("type") == "http.response.body"
                                    and message.get("body")
                                ):
                                    evt.set()

                            scope = {
                                "type": "http",
                                "asgi": {"version": "3.0"},
                                "http_version": "1.1",
                                "method": "GET",
                                "scheme": "http",
                                "path": "/mcp",
                                "raw_path": b"/mcp",
                                "query_string": b"",
                                "headers": [
                                    (b"authorization", f"Bearer {TOKEN_ALPHA}".encode()),
                                ],
                                "client": ("127.0.0.1", 12345),
                                "server": ("127.0.0.1", 8080),
                            }
                            await app(scope, _receive, _send)

                        stream_tasks.append(asyncio.create_task(_make_stream()))

                    await asyncio.wait_for(
                        asyncio.gather(*(evt.wait() for evt in ready_events)),
                        timeout=5.0,
                    )

                    transport = httpx.ASGITransport(app=app)
                    async with httpx.AsyncClient(
                        transport=transport, base_url="http://testserver"
                    ) as client:
                        health_resp = await client.get("/health")
                        assert health_resp.status_code == 200
                        assert health_resp.json() == {"status": "ok"}

                        start = time.monotonic()
                        mcp_resp = await asyncio.wait_for(
                            client.post(
                                "/mcp",
                                headers={"Authorization": f"Bearer {TOKEN_BETA}"},
                                json={"jsonrpc": "2.0", "id": 1},
                            ),
                            timeout=10.0,
                        )
                        elapsed = time.monotonic() - start

                        assert mcp_resp.status_code == 503
                        assert mcp_resp.json() == {"error": "Upstream connection pool exhausted"}
                        assert elapsed < 8.0
            finally:
                disconnect_streams.set()
                release_upstream.set()
                if stream_tasks:
                    await asyncio.wait_for(
                        asyncio.gather(*stream_tasks, return_exceptions=True),
                        timeout=5.0,
                    )
                server.close()
                await server.wait_closed()

        asyncio.run(_run())

    def test_end_to_end_real_loopback_tcp_streaming(self) -> None:
        """Verify real TCP wire streaming against an ephemeral local HTTP/1.1 server."""

        async def _upstream_client(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            try:
                raw_req = await reader.readuntil(b"\r\n\r\n")
                request_text = raw_req.decode("latin-1")
                assert "GET /mcp?tail=true HTTP/1.1" in request_text
                assert "authorization:" not in request_text.lower()
                writer.write(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/event-stream\r\n"
                    b"Transfer-Encoding: chunked\r\n"
                    b"\r\n"
                    b"c\r\n"
                    b"data: real\n\n\r\n"
                    b"0\r\n\r\n"
                )
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        async def _run() -> None:
            server = await asyncio.start_server(_upstream_client, host="127.0.0.1", port=0)
            port = server.sockets[0].getsockname()[1]
            try:
                app = create_app(
                    bearer_tokens={"agent_alpha": TOKEN_ALPHA},
                    upstream_url=f"http://127.0.0.1:{port}",
                    health_check_timeout=1.0,
                )
                async with app.router.lifespan_context(app):
                    transport = httpx.ASGITransport(app=app)
                    async with httpx.AsyncClient(
                        transport=transport, base_url="http://testserver"
                    ) as client:
                        health_resp = await client.get("/health")
                        assert health_resp.status_code == 200
                        assert health_resp.json() == {"status": "ok"}

                        mcp_resp = await client.get(
                            "/mcp?tail=true",
                            headers={"Authorization": f"Bearer {TOKEN_ALPHA}"},
                        )
                        assert mcp_resp.status_code == 200
                        assert mcp_resp.content == b"data: real\n\n"
            finally:
                server.close()
                await server.wait_closed()

        asyncio.run(_run())


class TestRequestBodySizeLimit:
    """Verify configurable MAX_REQUEST_BODY_BYTES enforcement in proxy_mcp."""

    def test_body_at_exact_limit_succeeds(self, monkeypatch: pytest.MonkeyPatch) -> None:
        received_body = b""

        def _handler(request: httpx.Request) -> httpx.Response:
            nonlocal received_body
            received_body = request.content
            return _async_json_response(200, {"size": len(request.content)})

        app = _make_mock_app(_handler, monkeypatch=monkeypatch, max_request_body_bytes=64)
        payload = b"A" * 64
        with TestClient(app) as client:
            resp = client.post(
                "/mcp",
                headers={"Authorization": f"Bearer {TOKEN_ALPHA}"},
                content=payload,
            )

        assert resp.status_code == 200
        assert resp.json() == {"size": 64}
        assert received_body == payload

    def test_oversized_content_length_returns_413_without_reading_body(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        upstream_called = False

        def _handler(_: httpx.Request) -> httpx.Response:
            nonlocal upstream_called
            upstream_called = True
            return _async_json_response(200, {"ok": True})

        app = _make_mock_app(_handler, monkeypatch=monkeypatch, max_request_body_bytes=64)

        async def _run() -> tuple[int, bytes, int]:
            receive_calls = 0
            status_code = 0
            response_body = bytearray()

            async def _receive() -> dict:
                nonlocal receive_calls
                receive_calls += 1
                return {"type": "http.request", "body": b"A" * 128, "more_body": False}

            async def _send(message: dict) -> None:
                nonlocal status_code
                if message["type"] == "http.response.start":
                    status_code = message["status"]
                elif message["type"] == "http.response.body":
                    response_body.extend(message.get("body", b""))

            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": "/mcp",
                "raw_path": b"/mcp",
                "query_string": b"",
                "headers": [
                    (b"authorization", f"Bearer {TOKEN_ALPHA}".encode()),
                    (b"content-length", b"128"),
                ],
                "client": ("127.0.0.1", 12345),
                "server": ("127.0.0.1", 8080),
            }

            async with app.router.lifespan_context(app):
                await app(scope, _receive, _send)

            return status_code, bytes(response_body), receive_calls

        with caplog.at_level(logging.INFO, logger="auth_proxy.audit"):
            status_code, body, receive_calls = asyncio.run(_run())

        assert status_code == 413
        assert json.loads(body) == {"error": "Payload Too Large"}
        assert receive_calls == 0
        assert not upstream_called
        log_text = "\n".join(rec.getMessage() for rec in caplog.records)
        assert "agent=agent_alpha" in log_text
        assert "method=POST" in log_text
        assert "path=/mcp" in log_text
        assert "status=413" in log_text
        assert TOKEN_ALPHA not in log_text

    def test_oversized_chunked_stream_returns_413_and_aborts_early(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        upstream_called = False

        def _handler(_: httpx.Request) -> httpx.Response:
            nonlocal upstream_called
            upstream_called = True
            return _async_json_response(200, {"ok": True})

        app = _make_mock_app(_handler, monkeypatch=monkeypatch, max_request_body_bytes=64)

        async def _run() -> tuple[int, bytes, int]:
            chunks = [b"A" * 30, b"B" * 30, b"C" * 30, b"D" * 30]
            receive_calls = 0
            status_code = 0
            response_body = bytearray()

            async def _receive() -> dict:
                nonlocal receive_calls
                idx = receive_calls
                receive_calls += 1
                if idx < len(chunks):
                    return {
                        "type": "http.request",
                        "body": chunks[idx],
                        "more_body": idx < len(chunks) - 1,
                    }
                return {"type": "http.request", "body": b"", "more_body": False}

            async def _send(message: dict) -> None:
                nonlocal status_code
                if message["type"] == "http.response.start":
                    status_code = message["status"]
                elif message["type"] == "http.response.body":
                    response_body.extend(message.get("body", b""))

            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": "/mcp",
                "raw_path": b"/mcp",
                "query_string": b"",
                "headers": [
                    (b"authorization", f"Bearer {TOKEN_ALPHA}".encode()),
                    (b"transfer-encoding", b"chunked"),
                ],
                "client": ("127.0.0.1", 12345),
                "server": ("127.0.0.1", 8080),
            }

            async with app.router.lifespan_context(app):
                await app(scope, _receive, _send)

            return status_code, bytes(response_body), receive_calls

        with caplog.at_level(logging.INFO, logger="auth_proxy.audit"):
            status_code, body, receive_calls = asyncio.run(_run())

        assert status_code == 413
        assert json.loads(body) == {"error": "Payload Too Large"}
        # Aborts immediately on the 3rd chunk (90 > 64) without reading the 4th chunk.
        assert receive_calls == 3
        assert not upstream_called
        assert any(
            "agent=agent_alpha" in r.message
            and "method=POST" in r.message
            and "path=/mcp" in r.message
            and "status=413" in r.message
            for r in caplog.records
        )

    def test_spoofed_small_content_length_still_bounded_by_stream(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        upstream_called = False

        def _handler(_: httpx.Request) -> httpx.Response:
            nonlocal upstream_called
            upstream_called = True
            return _async_json_response(200, {"ok": True})

        app = _make_mock_app(_handler, monkeypatch=monkeypatch, max_request_body_bytes=64)

        async def _run() -> tuple[int, bytes]:
            sent = False
            status_code = 0
            response_body = bytearray()

            async def _receive() -> dict:
                nonlocal sent
                if not sent:
                    sent = True
                    return {"type": "http.request", "body": b"X" * 100, "more_body": False}
                await asyncio.Event().wait()
                return {"type": "http.disconnect"}

            async def _send(message: dict) -> None:
                nonlocal status_code
                if message["type"] == "http.response.start":
                    status_code = message["status"]
                elif message["type"] == "http.response.body":
                    response_body.extend(message.get("body", b""))

            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": "/mcp",
                "raw_path": b"/mcp",
                "query_string": b"",
                "headers": [
                    (b"authorization", f"Bearer {TOKEN_ALPHA}".encode()),
                    (b"content-length", b"10"),
                ],
                "client": ("127.0.0.1", 12345),
                "server": ("127.0.0.1", 8080),
            }

            async with app.router.lifespan_context(app):
                await app(scope, _receive, _send)

            return status_code, bytes(response_body)

        status_code, body = asyncio.run(_run())
        assert status_code == 413
        assert json.loads(body) == {"error": "Payload Too Large"}
        assert not upstream_called

    @pytest.mark.parametrize(
        ("payload_size", "expected_status"),
        [
            (32, 200),
            (80, 413),
        ],
    )
    def test_malformed_content_length_falls_back_to_stream_counting(
        self,
        monkeypatch: pytest.MonkeyPatch,
        payload_size: int,
        expected_status: int,
    ) -> None:
        upstream_called = False

        def _handler(request: httpx.Request) -> httpx.Response:
            nonlocal upstream_called
            upstream_called = True
            return _async_json_response(200, {"size": len(request.content)})

        app = _make_mock_app(_handler, monkeypatch=monkeypatch, max_request_body_bytes=64)

        async def _run() -> tuple[int, bytes]:
            sent = False
            status_code = 0
            response_body = bytearray()

            async def _receive() -> dict:
                nonlocal sent
                if not sent:
                    sent = True
                    return {
                        "type": "http.request",
                        "body": b"M" * payload_size,
                        "more_body": False,
                    }
                await asyncio.Event().wait()
                return {"type": "http.disconnect"}

            async def _send(message: dict) -> None:
                nonlocal status_code
                if message["type"] == "http.response.start":
                    status_code = message["status"]
                elif message["type"] == "http.response.body":
                    response_body.extend(message.get("body", b""))

            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": "/mcp",
                "raw_path": b"/mcp",
                "query_string": b"",
                "headers": [
                    (b"authorization", f"Bearer {TOKEN_ALPHA}".encode()),
                    (b"content-length", b"not-a-number"),
                ],
                "client": ("127.0.0.1", 12345),
                "server": ("127.0.0.1", 8080),
            }

            async with app.router.lifespan_context(app):
                await app(scope, _receive, _send)

            return status_code, bytes(response_body)

        status_code, body = asyncio.run(_run())
        assert status_code == expected_status
        if expected_status == 200:
            assert json.loads(body) == {"size": payload_size}
            assert upstream_called
        else:
            assert json.loads(body) == {"error": "Payload Too Large"}
            assert not upstream_called

    def test_live_uvicorn_oversized_content_length_and_chunked_return_413(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Verify oversized Content-Length and Transfer-Encoding: chunked against live Uvicorn."""
        app = _make_mock_app(
            lambda _: _async_json_response(200, {"ok": True}),
            monkeypatch=monkeypatch,
            max_request_body_bytes=65_536,
        )
        port = _free_tcp_port()
        config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="error",
            access_log=False,
        )
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()

        try:
            deadline = time.monotonic() + 5.0
            while not server.started and time.monotonic() < deadline:
                time.sleep(0.02)
            assert server.started

            # 1) Oversized Content-Length request (> limit) -> expect HTTP 413
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                with suppress(BrokenPipeError, ConnectionResetError):
                    conn.request(
                        "POST",
                        "/mcp",
                        body=b"A" * (256 * 1024),
                        headers={"Authorization": f"Bearer {TOKEN_ALPHA}"},
                    )
                resp = conn.getresponse()
                assert resp.status == 413
                assert json.loads(resp.read()) == {"error": "Payload Too Large"}
            finally:
                conn.close()

            # 2) Oversized Transfer-Encoding: chunked request (no Content-Length) -> expect HTTP 413
            conn2 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn2.putrequest("POST", "/mcp")
                conn2.putheader("Authorization", f"Bearer {TOKEN_ALPHA}")
                conn2.putheader("Transfer-Encoding", "chunked")
                conn2.endheaders()
                chunk = b"B" * 16_384
                encoded_chunk = f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n"
                with suppress(BrokenPipeError, ConnectionResetError):
                    for _ in range(8):
                        conn2.send(encoded_chunk)
                    conn2.send(b"0\r\n\r\n")
                resp2 = conn2.getresponse()
                assert resp2.status == 413
                assert json.loads(resp2.read()) == {"error": "Payload Too Large"}
            finally:
                conn2.close()
        finally:
            server.should_exit = True
            thread.join(timeout=5.0)
