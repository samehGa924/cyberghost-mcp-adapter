"""Regression tests for scope enforcement at the generic HTTP-history MCP tool.

These tests use mocked Burp history and the mocked sanitizer from conftest.py.
They do not connect to Burp or send HTTP requests.
"""
import json
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from adapter import call_tool


def _record(host):
    return {
        "request": f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n",
        "response": "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
        "notes": "",
    }


def _params(offset=0):
    return SimpleNamespace(
        name="get_sanitized_http_history",
        arguments={"offset": offset},
    )


class GenericHistoryScopeTests(unittest.IsolatedAsyncioTestCase):
    async def test_returns_sanitized_in_scope_record(self):
        with patch(
            "adapter.fetch_record",
            new=AsyncMock(return_value=_record("www.cyberghostvpn.com")),
        ):
            result = await call_tool(None, _params())

        self.assertFalse(result.is_error)
        payload = json.loads(result.content[0].text)
        self.assertEqual(payload["sanitized"]["host_classification"], "in_scope")
        self.assertIn("report", payload)

    async def test_rejects_third_party_without_returning_data(self):
        with patch(
            "adapter.fetch_record",
            new=AsyncMock(return_value=_record("attacker.example")),
        ):
            result = await call_tool(None, _params())

        self.assertTrue(result.is_error)
        self.assertIn("outside the permitted scope", result.content[0].text)
        self.assertNotIn("attacker.example", result.content[0].text)

    async def test_rejects_unknown_scope(self):
        with patch(
            "adapter.fetch_record",
            new=AsyncMock(return_value=_record("test.dns-leak.cyberghost.app")),
        ):
            result = await call_tool(None, _params())

        self.assertTrue(result.is_error)
        self.assertIn("scope could not be established", result.content[0].text)

    async def test_fails_closed_when_sanitizer_raises(self):
        with patch(
            "adapter.fetch_record",
            new=AsyncMock(return_value=_record("www.cyberghostvpn.com")),
        ), patch("adapter.sanitize_http", side_effect=RuntimeError("sanitizer failure")):
            result = await call_tool(None, _params())

        self.assertTrue(result.is_error)
        self.assertEqual(result.content[0].text, "Sanitization pipeline failed")

    async def test_rejects_invalid_http_fields(self):
        invalid = {"request": "", "response": "HTTP/1.1 200 OK", "notes": ""}
        with patch(
            "adapter.fetch_record",
            new=AsyncMock(return_value=invalid),
        ):
            result = await call_tool(None, _params())

        self.assertTrue(result.is_error)
        self.assertIn("invalid, incomplete, or out-of-scope", result.content[0].text)


if __name__ == "__main__":
    unittest.main()
