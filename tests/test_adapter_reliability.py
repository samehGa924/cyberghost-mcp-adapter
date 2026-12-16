"""Unit tests for adapter.py reliability and coverage gaps.

All tests in this file use explicitly identified mocks. No live Burp
connection, no real Burp traffic, and no NVIDIA API calls are used.
These are unit tests only — they do not validate the live integration
path against a running Burp SSE server.
"""

import asyncio
import json
import os
import sys
import types as _types
import unittest
from unittest.mock import MagicMock, patch

# Ensure we import the REAL mcp module. The sibling test module
# test_adapter_rejection_categories.py stubs sys.modules["mcp"] and never
# restores it; pytest runs modules alphabetically, so without this guard the
# stubbed mcp would leak into this file and break isinstance checks against
# adapter.py's real mcp.types.
import mcp as _mcp_candidate
if not hasattr(_mcp_candidate, "ClientSession"):
    # Evict the stubbed mcp (and submodules) so the real package loads.
    for _mod in list(sys.modules):
        if _mod == "mcp" or _mod.startswith("mcp."):
            del sys.modules[_mod]
    import importlib

    _real_mcp = importlib.import_module("mcp")
    sys.modules["mcp"] = _real_mcp

sys.path.insert(0, "src")

# Import adapter BEFORE capturing types so that mocks build TextContent
# instances that are identical to the ones adapter.py isinstance-checks
# against. This is critical because test_adapter_rejection_categories.py
# stubs sys.modules["mcp"] and never restores it; pytest module ordering can
# otherwise leave adapter.py bound to one mcp.types and this file to another.
import adapter as _adapter_mod  # noqa: F401  (ensures real mcp.types is loaded)

from adapter import (
    BURP_URL,
    MAX_OFFSET,
    call_tool,
    error_result,
    list_tools,
)

# Use adapter's own types binding so isinstance checks in adapter.py pass.
types = _adapter_mod.types

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class _Params:
    def __init__(self, name, arguments):
        self.name = name
        self.arguments = arguments


def _make_params(name, arguments):
    return _Params(name, arguments)


# ---------------------------------------------------------------------------
# Fake SSE / session stack for successful-path unit tests
# ---------------------------------------------------------------------------


class _FakeSseCM:
    """Async context manager returning (read, write) mocks."""

    def __init__(self, session):
        self.session = session

    async def __aenter__(self):
        return (MagicMock(), MagicMock())

    async def __aexit__(self, *args):
        return False


class _FakeSession:
    def __init__(self, call_tool_impl):
        self._call_tool_impl = call_tool_impl
        self.initialize_called = False

    async def initialize(self):
        self.initialize_called = True
        return None

    async def call_tool(self, tool, arguments):
        return await self._call_tool_impl(tool, arguments)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


def _make_sse_mock(session):
    """Callable mock that returns an async context manager for sse_client."""

    def _factory(*args, **kwargs):
        return _FakeSseCM(session)

    return _factory


def _make_boom_sse_mock(exc):
    """Callable mock returning an ACM whose __aenter__ raises exc.

    sse_client is a factory: calling it returns an async context manager.
    Patching with an async coroutine would return an unawaited coroutine
    (RuntimeWarning). This helper correctly models sse_client as a callable
    that returns an ACM, with __aenter__ raising the desired exception.
    """

    class _BoomCM:
        async def __aenter__(self):
            raise exc

        async def __aexit__(self, *args):
            return False

    def _factory(*args, **kwargs):
        return _BoomCM()

    return _factory


# Valid HTTP record fixtures built programmatically to avoid escaping issues.
_CRLF = "\r\n"


def _record(request_host="example.com", in_scope=True):
    host = "www.cyberghostvpn.com" if in_scope else request_host
    return json.dumps(
        {
            "request": "GET / HTTP/1.1" + _CRLF + "Host: " + host + _CRLF + _CRLF,
            "response": (
                "HTTP/1.1 200 OK" + _CRLF + "Content-Length: 2" + _CRLF + _CRLF + "OK"
            ),
            "requestBytes": 100,
            "responseBytes": 200,
        }
    )


_VALID_RECORD = _record(in_scope=True)
_OUT_OF_SCOPE_RECORD = _record(in_scope=False)
_SIMPLE_RECORD = _record(in_scope=True)


# ---------------------------------------------------------------------------
# tools/list registration tests
# ---------------------------------------------------------------------------


class ToolRegistrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_list_tools_returns_two_registered_tools(self):
        result = await list_tools(None, None)
        names = [t.name for t in result.tools]
        self.assertEqual(
            names,
            ["get_sanitized_http_history", "get_sanitized_cyberghost_history"],
        )
        self.assertEqual(len(names), len(set(names)), "duplicate tool names")

    async def test_get_sanitized_http_history_schema(self):
        result = await list_tools(None, None)
        tool = next(
            t for t in result.tools if t.name == "get_sanitized_http_history"
        )
        self.assertEqual(tool.input_schema.get("type"), "object")
        self.assertEqual(tool.input_schema.get("required"), ["offset"])
        props = tool.input_schema.get("properties", {})
        self.assertIn("offset", props)
        self.assertEqual(props["offset"]["type"], "integer")
        self.assertEqual(props["offset"]["minimum"], 0)
        self.assertEqual(props["offset"]["maximum"], MAX_OFFSET)
        self.assertFalse(tool.input_schema.get("additionalProperties", True))

    async def test_get_sanitized_cyberghost_history_schema(self):
        result = await list_tools(None, None)
        tool = next(
            t
            for t in result.tools
            if t.name == "get_sanitized_cyberghost_history"
        )
        self.assertEqual(tool.input_schema.get("required"), ["count", "offset"])
        props = tool.input_schema.get("properties", {})
        self.assertIn("count", props)
        self.assertIn("offset", props)
        self.assertEqual(props["count"]["minimum"], 1)
        self.assertEqual(props["count"]["maximum"], 20)
        self.assertEqual(props["offset"]["minimum"], 0)
        self.assertEqual(props["offset"]["maximum"], MAX_OFFSET)
        self.assertFalse(tool.input_schema.get("additionalProperties", True))


# ---------------------------------------------------------------------------
# Unknown tool handling
# ---------------------------------------------------------------------------


class UnknownToolTests(unittest.IsolatedAsyncioTestCase):
    async def test_unknown_tool_returns_error(self):
        result = await call_tool(None, _make_params("does_not_exist", {}))
        self.assertTrue(result.is_error)
        self.assertEqual(len(result.content), 1)
        self.assertIsInstance(result.content[0].text, str)


# ---------------------------------------------------------------------------
# Burp SSE connection failures (connection refused / timeout)
# ---------------------------------------------------------------------------


class BurpConnectionFailureTests(unittest.IsolatedAsyncioTestCase):
    async def test_connection_refused_on_fetch_record(self):
        """sse_client raises ConnectionRefusedError -> error_result."""

        with patch("adapter.sse_client", new=_make_boom_sse_mock(ConnectionRefusedError("connection refused"))):
            result = await call_tool(
                None,
                _make_params("get_sanitized_http_history", {"offset": 0}),
            )
        self.assertTrue(result.is_error)

    async def test_connection_refused_on_fetch_history(self):
        """sse_client raises ConnectionRefusedError for ids query."""

        with patch("adapter.sse_client", new=_make_boom_sse_mock(ConnectionRefusedError("connection refused"))):
            result = await call_tool(
                None,
                _make_params(
                    "get_sanitized_cyberghost_history",
                    {"count": 1, "offset": 0},
                ),
            )
        self.assertTrue(result.is_error)

    async def test_timeout_on_fetch_record(self):
        """sse_client raises asyncio.TimeoutError -> error_result."""

        with patch("adapter.sse_client", new=_make_boom_sse_mock(asyncio.TimeoutError("timed out"))):
            result = await call_tool(
                None,
                _make_params("get_sanitized_http_history", {"offset": 0}),
            )
        self.assertTrue(result.is_error)


# ---------------------------------------------------------------------------
# Successful processing path with mocks (unit tests, not live Burp)
# ---------------------------------------------------------------------------


class SuccessfulProcessingTests(unittest.IsolatedAsyncioTestCase):
    async def _build_ids_session(self, id_json, record_responses):
        """Session for get_sanitized_cyberghost_history: ids query then record fetch."""
        responses = list(record_responses)

        async def call_tool_impl(tool, arguments):
            if tool == "get_proxy_http_history_ids_regex":
                m = MagicMock()
                m.is_error = False
                m.content = [types.TextContent(text=id_json)]
                return m
            if tool == "get_proxy_http_history_record":
                is_error, blocks = responses.pop(0)
                m = MagicMock()
                m.is_error = is_error
                m.content = [types.TextContent(text=b) for b in blocks]
                return m
            raise AssertionError(f"unexpected tool {tool}")

        return _FakeSession(call_tool_impl)

    async def _build_history_session(self, record_text):
        """Session for get_sanitized_http_history: single record fetch."""

        async def call_tool_impl(tool, arguments):
            if tool == "get_proxy_http_history":
                m = MagicMock()
                m.is_error = False
                m.content = [types.TextContent(text=record_text)]
                return m
            raise AssertionError(f"unexpected tool {tool}")

        return _FakeSession(call_tool_impl)

    async def test_get_sanitized_http_history_success(self):
        """Valid record flows through validation + sanitization + output."""
        session = await self._build_history_session(_SIMPLE_RECORD)
        sse_mock = _make_sse_mock(session)
        with patch("adapter.sse_client", new=sse_mock), patch(
            "adapter.ClientSession", return_value=session
        ):
            result = await call_tool(
                None, _make_params("get_sanitized_http_history", {"offset": 7})
            )
        self.assertFalse(result.is_error)
        self.assertEqual(len(result.content), 1)
        payload = json.loads(result.content[0].text)
        self.assertIn("sanitized", payload)
        self.assertIn("report", payload)

    async def test_get_sanitized_http_history_invalid_record(self):
        """Record that fails validate_record -> error_result through call_tool."""
        invalid_record = json.dumps(
            {
                "request": "",
                "response": "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
                "requestBytes": 100,
                "responseBytes": 200,
            }
        )
        session = await self._build_history_session(invalid_record)
        sse_mock = _make_sse_mock(session)
        with patch("adapter.sse_client", new=sse_mock), patch(
            "adapter.ClientSession", return_value=session
        ):
            result = await call_tool(
                None, _make_params("get_sanitized_http_history", {"offset": 7})
            )
        self.assertTrue(result.is_error)
        self.assertEqual(result.content[0].text, "Record rejected: invalid or incomplete data")

    async def test_get_sanitized_http_history_sanitizer_failure(self):
        """sanitize_http raises ValueError -> error_result through call_tool."""
        valid_record = json.dumps(
            {
                "request": "GET / HTTP/1.1\r\nHost: www.cyberghostvpn.com\r\n\r\n",
                "response": "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
                "requestBytes": 100,
                "responseBytes": 200,
            }
        )

        async def call_tool_impl(tool, arguments):
            if tool == "get_proxy_http_history":
                m = MagicMock()
                m.is_error = False
                m.content = [types.TextContent(text=valid_record)]
                return m
            raise AssertionError(f"unexpected tool {tool}")

        session = _FakeSession(call_tool_impl)
        sse_mock = _make_sse_mock(session)

        with patch("adapter.sse_client", new=sse_mock), patch(
            "adapter.ClientSession", return_value=session
        ), patch(
            "adapter.sanitize_http",
            side_effect=ValueError("sanitizer rejected"),
        ):
            result = await call_tool(
                None, _make_params("get_sanitized_http_history", {"offset": 7})
            )
        self.assertTrue(result.is_error)
        self.assertEqual(result.content[0].text, "Record rejected: invalid or incomplete data")

    async def test_get_sanitized_http_history_sanitizer_pipeline_failure(self):
        """sanitize_http raises non-ValueError -> "Sanitization pipeline failed"."""
        valid_record = json.dumps(
            {
                "request": "GET / HTTP/1.1\r\nHost: www.cyberghostvpn.com\r\n\r\n",
                "response": "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
                "requestBytes": 100,
                "responseBytes": 200,
            }
        )

        async def call_tool_impl(tool, arguments):
            if tool == "get_proxy_http_history":
                m = MagicMock()
                m.is_error = False
                m.content = [types.TextContent(text=valid_record)]
                return m
            raise AssertionError(f"unexpected tool {tool}")

        session = _FakeSession(call_tool_impl)
        sse_mock = _make_sse_mock(session)

        # A non-ValueError exception from sanitize_http reaches the generic
        # pipeline failure branch.
        with patch("adapter.sse_client", new=sse_mock), patch(
            "adapter.ClientSession", return_value=session
        ), patch(
            "adapter.sanitize_http",
            side_effect=RuntimeError("sanitizer crashed"),
        ):
            result = await call_tool(
                None, _make_params("get_sanitized_http_history", {"offset": 7})
            )
        self.assertTrue(result.is_error)
        self.assertEqual(result.content[0].text, "Sanitization pipeline failed")

    async def test_get_sanitized_http_history_end_of_items(self):
        """Burp reports end of items -> error_result (no record)."""

        async def call_tool_impl(tool, arguments):
            if tool == "get_proxy_http_history":
                m = MagicMock()
                m.is_error = False
                m.content = [
                    types.TextContent(text="Reached end of items")
                ]
                return m
            raise AssertionError(f"unexpected tool {tool}")

        session = _FakeSession(call_tool_impl)
        sse_mock = _make_sse_mock(session)
        with patch("adapter.sse_client", new=sse_mock), patch(
            "adapter.ClientSession", return_value=session
        ):
            result = await call_tool(
                None, _make_params("get_sanitized_http_history", {"offset": 0})
            )
        self.assertTrue(result.is_error)
        self.assertEqual(
            result.content[0].text, "No history record at this offset"
        )

    async def test_get_sanitized_cyberghost_history_accepted_record(self):
        """In-scope CyberGhost record is accepted and sanitized."""
        session = await self._build_ids_session(
            '{"id": 3}', [(False, [_VALID_RECORD])]
        )
        sse_mock = _make_sse_mock(session)
        with patch("adapter.sse_client", new=sse_mock), patch(
            "adapter.ClientSession", return_value=session
        ):
            result = await call_tool(
                None,
                _make_params(
                    "get_sanitized_cyberghost_history",
                    {"count": 1, "offset": 0},
                ),
            )
        self.assertFalse(result.is_error)
        payload = json.loads(result.content[0].text)
        self.assertEqual(payload["requested"], 1)
        self.assertEqual(payload["returned"], 1)
        self.assertEqual(payload["rejected"], 0)
        self.assertEqual(len(payload["records"]), 1)

    async def test_get_sanitized_cyberghost_history_rejected_out_of_scope(self):
        """Out-of-scope record is rejected with correct category."""
        session = await self._build_ids_session(
            '{"id": 4}', [(False, [_OUT_OF_SCOPE_RECORD])]
        )
        sse_mock = _make_sse_mock(session)
        with patch("adapter.sse_client", new=sse_mock), patch(
            "adapter.ClientSession", return_value=session
        ):
            result = await call_tool(
                None,
                _make_params(
                    "get_sanitized_cyberghost_history",
                    {"count": 1, "offset": 0},
                ),
            )
        self.assertFalse(result.is_error)
        payload = json.loads(result.content[0].text)
        self.assertEqual(payload["returned"], 0)
        self.assertEqual(payload["rejected"], 1)
        self.assertEqual(
            payload["rejection_categories"]["out_of_scope"], 1
        )


# ---------------------------------------------------------------------------
# Scope enforcement and sanitization on accepted/rejected records
# ---------------------------------------------------------------------------


class ScopeEnforcementTests(unittest.IsolatedAsyncioTestCase):
    def valid_record(self, host="www.cyberghostvpn.com"):
        return {
            "request": "GET / HTTP/1.1\r\nHost: "
            + host
            + "\r\n\r\n",
            "response": "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
            "notes": "",
        }

    def test_accept_in_scope_host(self):
        from adapter import sanitize_in_scope_record

        record = self.valid_record("www.cyberghostvpn.com")
        result = sanitize_in_scope_record(record, "test")
        self.assertEqual(result["status"], "accepted")
        self.assertEqual(
            result["sanitized"]["host_classification"], "in_scope"
        )

    def test_reject_third_party_host(self):
        from adapter import sanitize_in_scope_record

        record = self.valid_record("example.com")
        result = sanitize_in_scope_record(record, "test")
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "out_of_scope")

    def test_reject_uncertain_scope_host(self):
        from adapter import sanitize_in_scope_record

        record = self.valid_record("test.dns-leak.cyberghost.app")
        result = sanitize_in_scope_record(record, "test")
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "unknown_scope")


# ---------------------------------------------------------------------------
# main() stdio startup (behavior where practical without live server)
# ---------------------------------------------------------------------------


class MainStartupTests(unittest.TestCase):
    def test_main_uses_stdio_server(self):
        """main() is wired to stdio_server — entry point is importable and configured."""
        import adapter

        self.assertIsNotNone(adapter.server)
        self.assertTrue(hasattr(adapter, "main"))
        import inspect

        source = inspect.getsource(adapter.main)
        self.assertIn("stdio_server", source)


class ConfigurationTests(unittest.TestCase):
    """Tests for the CYBERGHOST_EVIDENCE_ROOT configuration behavior."""

    def _clear_adapter_cache(self):
        """Evict adapter and sanitizer from sys.modules and sys.path."""
        for mod in list(sys.modules):
            if mod == "adapter" or mod == "sanitizer":
                del sys.modules[mod]
        sys.path[:] = [p for p in sys.path if "cyberghost-evidence" not in p]

    def _install_fake_sanitizer(self):
        """Install a mock sanitizer module so adapter can import."""
        from unittest.mock import MagicMock

        fake_sanitizer = MagicMock()
        fake_sanitizer.sanitize_http = MagicMock(
            return_value=(
                {"host_classification": "in_scope", "source": "test"},
                {"host_classification": "in_scope", "status": "sanitized"},
            )
        )
        fake_sanitizer.classify_host = MagicMock(
            side_effect=lambda host: "in_scope"
            if "cyberghost" in str(host).lower()
            else "third_party"
        )
        sys.modules["sanitizer"] = fake_sanitizer

    def _remove_fake_sanitizer(self):
        """Remove the mock sanitizer from sys.modules."""
        sys.modules.pop("sanitizer", None)

    def test_default_evidence_root_is_relative(self):
        """adapter.py defaults to a relative 'evidence' path, not a personal path."""
        import os

        prev = os.environ.pop("CYBERGHOST_EVIDENCE_ROOT", None)
        self._clear_adapter_cache()
        try:
            self._install_fake_sanitizer()
            import adapter as fresh_adapter

            self.assertEqual(fresh_adapter._EVIDENCE_ROOT, "evidence")
        finally:
            self._remove_fake_sanitizer()
            if prev is not None:
                os.environ["CYBERGHOST_EVIDENCE_ROOT"] = prev
            else:
                os.environ.pop("CYBERGHOST_EVIDENCE_ROOT", None)
            self._clear_adapter_cache()

    def test_env_var_overrides_evidence_root(self):
        """CYBERGHOST_EVIDENCE_ROOT overrides the default and restores the environment."""
        import os

        previous = os.environ.get("CYBERGHOST_EVIDENCE_ROOT")
        os.environ["CYBERGHOST_EVIDENCE_ROOT"] = "/tmp/test_evidence_root"
        self._clear_adapter_cache()
        try:
            self._install_fake_sanitizer()
            import adapter as reconfigured_adapter

            self.assertEqual(reconfigured_adapter._EVIDENCE_ROOT, "/tmp/test_evidence_root")
        finally:
            self._remove_fake_sanitizer()
            if previous is None:
                os.environ.pop("CYBERGHOST_EVIDENCE_ROOT", None)
            else:
                os.environ["CYBERGHOST_EVIDENCE_ROOT"] = previous
            self._clear_adapter_cache()

    def test_nonexistent_evidence_root_fails_closed(self):
        """A non-existent evidence root raises ImportError at import time."""
        import importlib
        import os

        os.environ["CYBERGHOST_EVIDENCE_ROOT"] = "/nonexistent/evidence/path"
        self._clear_adapter_cache()
        try:
            with self.assertRaises(ImportError):
                importlib.import_module("adapter")
        finally:
            del os.environ["CYBERGHOST_EVIDENCE_ROOT"]
            self._clear_adapter_cache()


if __name__ == "__main__":
    unittest.main()