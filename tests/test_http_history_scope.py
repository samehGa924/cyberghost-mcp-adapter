"""Regression tests for scope enforcement at the generic HTTP-history MCP tool.

These tests use mocked Burp history and the mocked sanitizer from conftest.py.
They do not connect to Burp or send HTTP requests.
"""
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from adapter import call_tool


def _record(host):
    return {
        "request": f"GET / HTTP/1.1\\r\\nHost: {host}\\r\\n\\r\\n",
        "response": "HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nOK",
        "notes": "",
    }


def _params(offset=0):
    return SimpleNamespace(
        name="get_sanitized_http_history",
        arguments={"offset": offset},
    )


@pytest.mark.asyncio
async def test_generic_history_returns_sanitized_in_scope_record():
    with patch("adapter.fetch_record", new=AsyncMock(return_value=_record("www.cyberghostvpn.com"))):
        result = await call_tool(None, _params())

    assert result.is_error is False
    payload = json.loads(result.content[0].text)
    assert payload["sanitized"]["host_classification"] == "in_scope"
    assert "report" in payload


@pytest.mark.asyncio
async def test_generic_history_rejects_third_party_record_without_returning_data():
    with patch("adapter.fetch_record", new=AsyncMock(return_value=_record("attacker.example"))):
        result = await call_tool(None, _params())

    assert result.is_error is True
    assert "outside the permitted scope" in result.content[0].text
    assert "attacker.example" not in result.content[0].text


@pytest.mark.asyncio
async def test_generic_history_rejects_unknown_scope_record():
    with patch("adapter.fetch_record", new=AsyncMock(return_value=_record("test.dns-leak.cyberghost.app"))):
        result = await call_tool(None, _params())

    assert result.is_error is True
    assert "scope could not be established" in result.content[0].text


@pytest.mark.asyncio
async def test_generic_history_fails_closed_when_sanitizer_raises():
    with patch("adapter.fetch_record", new=AsyncMock(return_value=_record("www.cyberghostvpn.com"))), patch(
        "adapter.sanitize_http", side_effect=RuntimeError("sanitizer failure")
    ):
        result = await call_tool(None, _params())

    assert result.is_error is True
    assert result.content[0].text == "Sanitization pipeline failed"


@pytest.mark.asyncio
async def test_generic_history_rejects_missing_or_invalid_http_fields():
    invalid = {"request": "", "response": "HTTP/1.1 200 OK", "notes": ""}
    with patch("adapter.fetch_record", new=AsyncMock(return_value=invalid)):
        result = await call_tool(None, _params())

    assert result.is_error is True
    assert "invalid, incomplete, or out-of-scope" in result.content[0].text
