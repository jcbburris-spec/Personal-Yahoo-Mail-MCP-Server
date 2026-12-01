"""Opt-in Streamable HTTP and live read-only Yahoo IMAP integration tests.

Skipped by default in unit test runs and CI unless RUN_MCP_INTEGRATION=1,
MCP_INTEGRATION_URL, and MCP_INTEGRATION_TOKEN are set.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import httpx
import pytest

_RUN_INTEGRATION = os.environ.get("RUN_MCP_INTEGRATION") == "1"
_BASE_URL = os.environ.get("MCP_INTEGRATION_URL", "").rstrip("/")
_TOKEN = os.environ.get("MCP_INTEGRATION_TOKEN", "")
_RUN_LIVE_IMAP = os.environ.get("RUN_LIVE_YAHOO_IMAP") == "1"

pytestmark = pytest.mark.skipif(
    not (_RUN_INTEGRATION and _BASE_URL and _TOKEN),
    reason=(
        "Opt-in integration suite requires RUN_MCP_INTEGRATION=1, "
        "MCP_INTEGRATION_URL, and MCP_INTEGRATION_TOKEN."
    ),
)

REQUIRED_READ_TOOLS = frozenset(
    {
        "list_available_accounts",
        "list_mailboxes",
        "list_emails_metadata",
        "get_emails_content",
    }
)


def _parse_mcp_payload(response: httpx.Response) -> dict[str, Any]:
    """Decode a JSON-RPC response from either application/json or text/event-stream."""
    content_type = response.headers.get("content-type", "")
    if "text/event-stream" in content_type:
        for line in response.text.splitlines():
            if line.startswith("data:"):
                raw = line[len("data:") :].strip()
                if raw:
                    return json.loads(raw)
        raise AssertionError("SSE response contained no JSON-RPC data event")
    return response.json()


class _MCPSession:
    """Minimal Streamable HTTP MCP JSON-RPC client for integration verification."""

    def __init__(self, client: httpx.Client, token: str) -> None:
        self._client = client
        self._next_id = 1
        self.headers: dict[str, str] = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        self.session_id: str | None = None

    def initialize(self) -> dict[str, Any]:
        resp = self._client.post(
            "/mcp",
            headers=self.headers,
            json={
                "jsonrpc": "2.0",
                "id": self._alloc_id(),
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "mcp-integration-suite", "version": "0.1.0"},
                },
            },
        )
        assert resp.status_code == 200
        sid = resp.headers.get("mcp-session-id")
        if sid:
            self.session_id = sid
            self.headers["Mcp-Session-Id"] = sid

        notif = self._client.post(
            "/mcp",
            headers=self.headers,
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
        )
        assert notif.status_code in (200, 202, 204)
        return _parse_mcp_payload(resp)

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        resp = self._client.post(
            "/mcp",
            headers=self.headers,
            json={
                "jsonrpc": "2.0",
                "id": self._alloc_id(),
                "method": method,
                "params": params or {},
            },
        )
        assert resp.status_code == 200
        return _parse_mcp_payload(resp)

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.request("tools/call", {"name": name, "arguments": arguments or {}})

    def close(self) -> None:
        if self.session_id:
            self._client.delete("/mcp", headers=self.headers)

    def _alloc_id(self) -> int:
        req_id = self._next_id
        self._next_id += 1
        return req_id


@contextmanager
def _open_mcp_session() -> Iterator[_MCPSession]:
    with httpx.Client(base_url=_BASE_URL, timeout=30.0) as client:
        session = _MCPSession(client, _TOKEN)
        session.initialize()
        try:
            yield session
        finally:
            session.close()


def _extract_structured_result(rpc_body: dict[str, Any]) -> Any:
    result = rpc_body.get("result", {})
    assert not result.get("isError"), "Expected successful tool result, got error response"
    structured = result.get("structuredContent")
    if structured is not None:
        return structured.get("result", structured)
    content = result.get("content", [])
    if content and isinstance(content[0], dict) and "text" in content[0]:
        return json.loads(content[0]["text"])
    return result


def test_health_returns_200_ok() -> None:
    with httpx.Client(base_url=_BASE_URL, timeout=10.0) as client:
        resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_mcp_unauthenticated_returns_401() -> None:
    with httpx.Client(base_url=_BASE_URL, timeout=10.0) as client:
        resp = client.post(
            "/mcp",
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
    assert resp.status_code == 401
    assert resp.headers.get("www-authenticate") == "Bearer"


def test_mcp_wrong_token_returns_403() -> None:
    wrong_token = ("0" * 64) if _TOKEN != ("0" * 64) else ("1" * 64)
    with httpx.Client(base_url=_BASE_URL, timeout=10.0) as client:
        resp = client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {wrong_token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
    assert resp.status_code == 403


def test_mcp_streamable_http_handshake_and_tools_list() -> None:
    with _open_mcp_session() as session:
        tools_resp = session.request("tools/list")
        tools = tools_resp["result"]["tools"]
        tool_names = {tool["name"] for tool in tools}
        assert REQUIRED_READ_TOOLS.issubset(tool_names)


def test_read_only_guardrails_block_mutations_and_attachments() -> None:
    with _open_mcp_session() as session:
        accounts_resp = session.call_tool("list_available_accounts")
        accounts = _extract_structured_result(accounts_resp)
        assert isinstance(accounts, list) and len(accounts) >= 1
        assert all(acc.get("can_send") is False for acc in accounts)
        account_name = accounts[0]["account_name"]
        assert accounts[0].get("can_receive") is True

        blocked_calls = [
            (
                "send_email",
                {
                    "account_name": account_name,
                    "recipients": ["blocked@example.invalid"],
                    "subject": "blocked",
                    "body": "blocked",
                },
            ),
            (
                "save_draft",
                {
                    "account_name": account_name,
                    "subject": "blocked",
                    "body": "blocked",
                },
            ),
            (
                "delete_emails",
                {
                    "account_name": account_name,
                    "email_ids": ["1"],
                },
            ),
            (
                "download_attachment",
                {
                    "account_name": account_name,
                    "email_id": "1",
                    "attachment_name": "blocked.txt",
                    "save_path": "/tmp/blocked.txt",
                },
            ),
            (
                "get_attachment_content",
                {
                    "account_name": account_name,
                    "email_id": "1",
                    "attachment_name": "blocked.txt",
                },
            ),
            (
                "email_command",
                {
                    "account_name": account_name,
                    "protocol": "imap",
                    "commands": [{"command": "NOOP"}],
                },
            ),
        ]

        for tool_name, args in blocked_calls:
            resp = session.call_tool(tool_name, args)
            is_rejected = "error" in resp or resp.get("result", {}).get("isError") is True
            assert is_rejected, f"Expected {tool_name} to be blocked in read-only mode"


@pytest.mark.skipif(
    not _RUN_LIVE_IMAP,
    reason="Live Yahoo IMAP verification requires RUN_LIVE_YAHOO_IMAP=1.",
)
def test_live_yahoo_imap_read_only_bounded() -> None:
    with _open_mcp_session() as session:
        accounts_resp = session.call_tool("list_available_accounts")
        accounts = _extract_structured_result(accounts_resp)
        receivable = [acc for acc in accounts if acc.get("can_receive") is True]
        assert receivable, "Expected at least one receivable IMAP account"
        account_name = receivable[0]["account_name"]

        mailboxes_resp = session.call_tool("list_mailboxes", {"account_name": account_name})
        mailboxes = _extract_structured_result(mailboxes_resp)
        assert isinstance(mailboxes, list) and len(mailboxes) >= 1

        emails_resp = session.call_tool(
            "list_emails_metadata",
            {
                "account_name": account_name,
                "mailbox": "INBOX",
                "page": 1,
                "page_size": 3,
            },
        )
        emails_result = _extract_structured_result(emails_resp)
        if isinstance(emails_result, dict):
            items = emails_result.get("emails", emails_result.get("items", []))
        else:
            items = emails_result
        assert isinstance(items, list)
        assert len(items) <= 3
