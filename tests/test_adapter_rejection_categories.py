"""Tests for per-category rejection counters in adapter.py.

Covers all rejection categories introduced by the patch:

Fetch failures (produced by fetch_history_records):
  - invalid_record_id
  - fetch_error
  - unexpected_response_format
  - non_dict_record
  - invalid_byte_size
  - parse_error

Scope/sanitization failures (produced by the call_tool loop):
  - out_of_scope        (host classified third_party)
  - unknown_scope       (host classified scope_uncertain or missing)
  - validation_failure  (ValueError/TypeError from validate_record/sanitize)

Plus output-shape and raw-HTTP-exclusion tests.
"""

import json
import sys
import types as _types
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, "src")

# ---------------------------------------------------------------------------
# Stub the `mcp` package so adapter.py can be imported without the mcp module.
# ---------------------------------------------------------------------------
def _install_mcp_stubs():
    mcp = _types.ModuleType("mcp")

    class CallToolResult:
        def __init__(self, content, isError=False):
            self.content = content
            self.isError = isError

    class TextContent:
        def __init__(self, text):
            self.text = text

    class ListToolsResult:
        def __init__(self, tools):
            self.tools = tools

    class _Server:
        def __init__(self, *args, **kwargs):
            pass

        def add_request_handler(self, *args, **kwargs):
            pass

        async def run(self, *args, **kwargs):
            pass

        def create_initialization_options(self):
            return {}

    mcp.ClientSession = MagicMock
    mcp.types = _types.SimpleNamespace(
        CallToolResult=CallToolResult,
        TextContent=TextContent,
        ListToolsResult=ListToolsResult,
        PaginatedRequestParams=MagicMock,
        CallToolRequestParams=MagicMock,
    )
    mcp.server = _types.ModuleType("mcp.server")
    mcp.server.lowlevel = _types.ModuleType("mcp.server.lowlevel")
    mcp.server.lowlevel.Server = _Server
    mcp.server.stdio = _types.ModuleType("mcp.server.stdio")
    mcp.server.stdio.stdio_server = MagicMock
    sys.modules["mcp"] = mcp
    sys.modules["mcp.server"] = mcp.server
    sys.modules["mcp.server.lowlevel"] = mcp.server.lowlevel
    sys.modules["mcp.server.stdio"] = mcp.server.stdio

    mcp_client = _types.ModuleType("mcp.client")
    sys.modules["mcp.client"] = mcp_client

    mcp_client_sse = _types.ModuleType("mcp.client.sse")

    class _SseCtx:
        async def __aenter__(self):
            return (MagicMock(), MagicMock())

        async def __aexit__(self, *args):
            return False

    async def _fake_sse(*args, **kwargs):
        return _SseCtx()

    mcp_client_sse.sse_client = _fake_sse
    sys.modules["mcp.client.sse"] = mcp_client_sse


_install_mcp_stubs()

from adapter import (  # noqa: E402
    call_tool,
    fetch_history_records,
    sanitize_in_scope_record,
    types,
    validate_record,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
class _Params:
    def __init__(self, name, arguments):
        self.name = name
        self.arguments = arguments


def _make_params(name, arguments):
    return _Params(name, arguments)


def _make_record(request="GET / HTTP/1.1\r\nHost: www.cyberghostvpn.com\r\n\r\n",
                 response="HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
                 notes=""):
    return {"request": request, "response": response, "notes": notes}


# ---------------------------------------------------------------------------
# call_tool loop categorization tests
# ---------------------------------------------------------------------------
class CallToolRejectionCategorizationTests(unittest.IsolatedAsyncioTestCase):

    def _sanitize_side_effect(self, results):
        index = 0

        def effect(record, source_name):
            nonlocal index
            if index >= len(results):
                raise ValueError("sanitizer exhausted")
            value = results[index]
            index += 1
            return value

        return effect

    async def _run_cyberghost(self, records, sanitize_results=None):
        """Run call_tool for get_sanitized_cyberghost_history.

        `records` is the list returned by fetch_history_records (may contain
        _fetch_failure dicts or full records).
        `sanitize_results` overrides sanitize_in_scope_record per index.
        """
        with patch("adapter.fetch_history_records", new=AsyncMock(return_value=records)), \
             patch("adapter.sanitize_in_scope_record", side_effect=self._sanitize_side_effect(sanitize_results or [])):
            result = await call_tool(None, _make_params(
                "get_sanitized_cyberghost_history",
                {"count": len(records), "offset": 0},
            ))
        return json.loads(result.content[0].text)

    async def test_accepted_record(self):
        record = _make_record()
        accepted = {
            "status": "accepted",
            "sanitized": {"host_classification": "in_scope"},
            "report": {"host_classification": "in_scope"},
        }
        out = await self._run_cyberghost([record], [accepted])
        self.assertEqual(out["requested"], 1)
        self.assertEqual(out["returned"], 1)
        self.assertEqual(out["rejected"], 0)
        self.assertEqual(out["rejection_categories"]["out_of_scope"], 0)
        self.assertEqual(out["rejection_categories"]["unknown_scope"], 0)
        self.assertEqual(out["rejection_categories"]["validation_failure"], 0)
        self.assertEqual(len(out["records"]), 1)

    async def test_out_of_scope_rejection(self):
        record = _make_record(request="GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        result = {
            "status": "rejected",
            "reason": "out_of_scope",
            "sanitized": {"host_classification": "third_party"},
            "report": {"host_classification": "third_party"},
        }
        out = await self._run_cyberghost([record], [result])
        self.assertEqual(out["rejection_categories"]["out_of_scope"], 1)
        self.assertEqual(out["rejected"], 1)
        self.assertEqual(out["returned"], 0)

    async def test_unknown_scope_rejection(self):
        record = _make_record(request="GET /i HTTP/1.1\r\nHost: test.dns-leak.cyberghost.app\r\n\r\n")
        result = {
            "status": "rejected",
            "reason": "unknown_scope",
            "sanitized": {"host_classification": "scope_uncertain"},
            "report": {"host_classification": "scope_uncertain"},
        }
        out = await self._run_cyberghost([record], [result])
        self.assertEqual(out["rejection_categories"]["unknown_scope"], 1)
        self.assertEqual(out["rejected"], 1)
        self.assertEqual(out["returned"], 0)

    async def test_validation_failure_rejection(self):
        record = _make_record(request="<no request>")
        out = await self._run_cyberghost([record])
        # validate_record raises ValueError -> validation_failure
        self.assertEqual(out["rejection_categories"]["validation_failure"], 1)
        self.assertEqual(out["rejected"], 1)
        self.assertEqual(out["returned"], 0)

    async def test_rejected_equals_sum_of_categories(self):
        # Mix: 1 accepted, 1 out_of_scope, 1 unknown_scope, 1 validation_failure
        rec_ok = _make_record()
        rec_scope = _make_record(request="GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        rec_uncertain = _make_record(request="GET /i HTTP/1.1\r\nHost: test.dns-leak.cyberghost.app\r\n\r\n")
        rec_bad = _make_record(request="<no request>")

        results = [
            {"status": "accepted", "sanitized": {"host_classification": "in_scope"}, "report": {}},
            {"status": "rejected", "reason": "out_of_scope",
             "sanitized": {"host_classification": "third_party"}, "report": {}},
            {"status": "rejected", "reason": "unknown_scope",
             "sanitized": {"host_classification": "scope_uncertain"}, "report": {}},
        ]
        out = await self._run_cyberghost([rec_ok, rec_scope, rec_uncertain, rec_bad], results)
        total = sum(out["rejection_categories"].values())
        self.assertEqual(out["rejected"], 3)  # out_of_scope + unknown_scope + validation_failure
        self.assertEqual(out["returned"], 1)
        self.assertEqual(total, 3)
        self.assertEqual(out["rejection_categories"]["out_of_scope"], 1)
        self.assertEqual(out["rejection_categories"]["unknown_scope"], 1)
        self.assertEqual(out["rejection_categories"]["validation_failure"], 1)

    async def test_no_raw_http_in_output(self):
        record = _make_record(request="GET / HTTP/1.1\r\nCookie: secret=abc123\r\nAuthorization: Bearer ***\r\n\r\n",
                              response="HTTP/1.1 200 OK\r\nSet-Cookie: sess=xyz\r\n\r\nbody")
        result = {
            "status": "accepted",
            "sanitized": {
                "host_classification": "in_scope",
                "request": {"start_line": "GET / HTTP/1.1", "headers": {}, "body": ""},
                "response": {"start_line": "HTTP/1.1 200 OK", "headers": {}, "body": ""},
            },
            "report": {},
        }
        out = await self._run_cyberghost([record], [result])
        payload = json.dumps(out)
        # Sanitized field names are allowed.
        self.assertIn('"request"', payload)
        self.assertIn('"response"', payload)
        # Raw secrets must never appear.
        self.assertNotIn("secret=abc123", payload)
        self.assertNotIn("Bearer tok", payload)
        self.assertNotIn("sess=xyz", payload)
        self.assertNotIn("Cookie:", payload)
        self.assertNotIn("Authorization:", payload)
        self.assertNotIn("Set-Cookie:", payload)

    async def test_fetch_failure_invalid_record_id(self):
        records = [{"_fetch_failure": "invalid_record_id"}]
        out = await self._run_cyberghost(records)
        self.assertEqual(out["rejection_categories"]["invalid_record_id"], 1)
        self.assertEqual(out["rejected"], 1)
        self.assertEqual(out["returned"], 0)

    async def test_fetch_failure_fetch_error(self):
        records = [{"_fetch_failure": "fetch_error"}]
        out = await self._run_cyberghost(records)
        self.assertEqual(out["rejection_categories"]["fetch_error"], 1)
        self.assertEqual(out["rejected"], 1)

    async def test_fetch_failure_unexpected_response_format(self):
        records = [{"_fetch_failure": "unexpected_response_format"}]
        out = await self._run_cyberghost(records)
        self.assertEqual(out["rejection_categories"]["unexpected_response_format"], 1)
        self.assertEqual(out["rejected"], 1)

    async def test_fetch_failure_non_dict_record(self):
        records = [{"_fetch_failure": "non_dict_record"}]
        out = await self._run_cyberghost(records)
        self.assertEqual(out["rejection_categories"]["non_dict_record"], 1)
        self.assertEqual(out["rejected"], 1)

    async def test_fetch_failure_invalid_byte_size(self):
        records = [{"_fetch_failure": "invalid_byte_size"}]
        out = await self._run_cyberghost(records)
        self.assertEqual(out["rejection_categories"]["invalid_byte_size"], 1)
        self.assertEqual(out["rejected"], 1)

    async def test_fetch_failure_parse_error(self):
        records = [{"_fetch_failure": "parse_error"}]
        out = await self._run_cyberghost(records)
        self.assertEqual(out["rejection_categories"]["parse_error"], 1)
        self.assertEqual(out["rejected"], 1)


# ---------------------------------------------------------------------------
# fetch_history_records failure-marker tests (real async sse_client stack)
# ---------------------------------------------------------------------------
class _SseClientMock:
    """Callable mock that returns an async context manager for sse_client."""

    def __init__(self, session):
        self.session = session

    def __call__(self, *args, **kwargs):
        return _FakeSseCM(self.session)


class _FakeSession:
    def __init__(self, call_tool_impl):
        self._call_tool_impl = call_tool_impl

    async def initialize(self):
        return None

    async def call_tool(self, tool, arguments):
        return await self._call_tool_impl(tool, arguments)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


class _FakeSseCM:
    def __init__(self, session):
        self.session = session

    async def __aenter__(self):
        return (MagicMock(), MagicMock())

    async def __aexit__(self, *args):
        return False


class FetchHistoryRecordsMarkerTests(unittest.IsolatedAsyncioTestCase):

    async def _run_fetch(self, id_json, record_responses):
        """record_responses: list of (is_error, [text_blocks] | exception)."""
        responses = list(record_responses)

        async def call_tool_impl(tool, arguments):
            if tool == "get_proxy_http_history_ids_regex":
                m = MagicMock()
                m.is_error = False
                content = types.TextContent(text=id_json)
                m.content = [content]
                return m
            if tool == "get_proxy_http_history_record":
                is_error, blocks = responses.pop(0)
                m = MagicMock()
                m.is_error = is_error
                if isinstance(blocks, Exception):
                    raise blocks
                content_list = [types.TextContent(text=b) for b in blocks]
                m.content = content_list
                return m
            raise AssertionError(f"unexpected tool {tool}")

        session = _FakeSession(call_tool_impl)
        sse_mock = _SseClientMock(session)

        with patch("adapter.sse_client", new=sse_mock), \
             patch("adapter.ClientSession", return_value=session):
            records = await fetch_history_records(1, 0)
        return records

    async def test_invalid_record_id_marker(self):
        # ID response: one item with a non-int id (concatenated JSON object)
        id_json = '{"id": "not_an_int"}'
        records = await self._run_fetch(id_json, [])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["_fetch_failure"], "invalid_record_id")
        self.assertIsNone(records[0]["_fetch_detail"])

    async def test_fetch_error_marker(self):
        id_json = '{"id": 5}'
        records = await self._run_fetch(id_json, [(True, ["{}"])])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["_fetch_failure"], "fetch_error")
        self.assertIsNone(records[0]["_fetch_detail"])

    async def test_unexpected_response_format_marker(self):
        id_json = '{"id": 5}'
        records = await self._run_fetch(id_json, [(False, ["a", "b"])])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["_fetch_failure"], "unexpected_response_format")
        self.assertIsNone(records[0]["_fetch_detail"])

    async def test_non_dict_record_marker(self):
        # '"not a dict"' starts with '"' which is not '{' or '[',
        # so it's caught as non_json_response before reaching dict check
        id_json = '{"id": 5}'
        records = await self._run_fetch(id_json, [(False, ['"not a dict"'])])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["_fetch_failure"], "parse_error")
        self.assertEqual(records[0]["_fetch_detail"], "non_json_response")

    async def test_invalid_byte_size_marker(self):
        id_json = '{"id": 5}'
        record = '{"request": "GET / HTTP/1.1", "response": "HTTP/1.1 200 OK", "requestBytes": -1}'
        records = await self._run_fetch(id_json, [(False, [record])])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["_fetch_failure"], "invalid_byte_size")
        self.assertIsNone(records[0]["_fetch_detail"])

    async def test_parse_error_marker(self):
        # Valid ID JSON, but the fetched record starts with '{' but is
        # malformed JSON -> json.loads raises JSONDecodeError
        id_json = '{"id": 5}'
        records = await self._run_fetch(id_json, [(False, ['{not valid json'])])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["_fetch_failure"], "parse_error")
        self.assertEqual(records[0]["_fetch_detail"], "json.JSONDecodeError")

    # New focused tests for the non_json_response guard
    async def test_plain_text_response_marker(self):
        id_json = '{"id": 5}'
        # Plain text response, not starting with { or [
        records = await self._run_fetch(id_json, [(False, ['error: record not found'])])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["_fetch_failure"], "parse_error")
        self.assertEqual(records[0]["_fetch_detail"], "non_json_response")

    async def test_valid_json_object_marker(self):
        id_json = '{"id": 5}'
        record = '{"request": "GET / HTTP/1.1", "response": "HTTP/1.1 200 OK", "requestBytes": 100, "responseBytes": 200}'
        records = await self._run_fetch(id_json, [(False, [record])])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["request"], "GET / HTTP/1.1")

    async def test_valid_json_array_marker(self):
        id_json = '{"id": 5}'
        record = '[{"request": "GET / HTTP/1.1", "response": "HTTP/1.1 200 OK"}]'
        records = await self._run_fetch(id_json, [(False, [record])])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["_fetch_failure"], "non_dict_record")
        self.assertIsNone(records[0]["_fetch_detail"])

    async def test_malformed_json_brace_marker(self):
        id_json = '{"id": 5}'
        # Starts with '{' but is malformed -> JSONDecodeError
        records = await self._run_fetch(id_json, [(False, ['{incomplete'])])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["_fetch_failure"], "parse_error")
        self.assertEqual(records[0]["_fetch_detail"], "json.JSONDecodeError")

    async def test_empty_or_whitespace_response_marker(self):
        id_json = '{"id": 5}'
        # Empty or whitespace-only -> non_json_response
        for response in ["", "   ", "\n\t "]:
            records = await self._run_fetch(id_json, [(False, [response])])
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["_fetch_failure"], "parse_error")
            self.assertEqual(records[0]["_fetch_detail"], "non_json_response")

if __name__ == "__main__":
    unittest.main()
