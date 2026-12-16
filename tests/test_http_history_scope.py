"""Regression tests for scope enforcement at the generic HTTP-history MCP tool.

These tests use mocked Burp history and the mocked sanitizer from conftest.py.
They do not connect to Burp or send HTTP requests.
"""
import json
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch, MagicMock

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
    async def _call_with_record(self, record, sanitizer=None):
        namespace = call_tool.__globals__
        overrides = {"fetch_record": AsyncMock(return_value=record)}
        if sanitizer is not None:
            overrides["sanitize_http"] = sanitizer
        with patch.dict(namespace, overrides):
            return await call_tool(None, _params())

    async def test_returns_sanitized_in_scope_record(self):
        result = await self._call_with_record(_record("www.cyberghostvpn.com"))
        self.assertFalse(result.is_error)
        payload = json.loads(result.content[0].text)
        self.assertEqual(payload["sanitized"]["host_classification"], "in_scope")
        self.assertIn("report", payload)

    async def test_rejects_third_party_without_returning_data(self):
        result = await self._call_with_record(_record("attacker.example"))
        self.assertTrue(result.is_error)
        self.assertIn("outside the permitted scope", result.content[0].text)
        self.assertNotIn("attacker.example", result.content[0].text)

    async def test_rejects_unknown_scope(self):
        result = await self._call_with_record(_record("test.dns-leak.cyberghost.app"))
        self.assertTrue(result.is_error)
        self.assertIn("scope could not be established", result.content[0].text)

    async def test_fails_closed_when_sanitizer_raises(self):
        result = await self._call_with_record(
            _record("www.cyberghostvpn.com"),
            sanitizer=MagicMock(side_effect=RuntimeError("sanitizer failure")),
        )
        self.assertTrue(result.is_error)
        self.assertEqual(result.content[0].text, "Sanitization pipeline failed")

    async def test_rejects_invalid_http_fields(self):
        invalid = {"request": "", "response": "HTTP/1.1 200 OK", "notes": ""}
        result = await self._call_with_record(invalid)
        self.assertTrue(result.is_error)
        self.assertEqual(result.content[0].text, "Record rejected: invalid or incomplete data")


if __name__ == "__main__":
    unittest.main()
