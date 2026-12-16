import importlib.util
import json
import os
import sys
from pathlib import Path

from mcp import ClientSession, types
from mcp.client.sse import sse_client
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

_EVIDENCE_ROOT = os.environ.get("CYBERGHOST_EVIDENCE_ROOT", "evidence")
_SANITIZER_PATH = (
    Path(_EVIDENCE_ROOT).expanduser().resolve() / "sanitizer.py"
)

# Unit tests explicitly inject a fake sanitizer module through conftest.py.
# In normal execution, load only the sanitizer.py file under the configured
# evidence root; never fall back to an unrelated package on sys.path.
if os.environ.get("CYBERGHOST_ALLOW_TEST_SANITIZER_MOCK") == "1":
    try:
        from sanitizer import sanitize_http, classify_host
    except ImportError as exc:
        raise ImportError("Test sanitizer mock is unavailable") from exc
else:
    if not _SANITIZER_PATH.is_file():
        raise ImportError(
            f"Required sanitizer file not found: {_SANITIZER_PATH}"
        )

    _sanitizer_spec = importlib.util.spec_from_file_location(
        "_cyberghost_external_sanitizer", _SANITIZER_PATH
    )
    if _sanitizer_spec is None or _sanitizer_spec.loader is None:
        raise ImportError(
            f"Unable to load sanitizer from {_SANITIZER_PATH}"
        )

    _sanitizer_module = importlib.util.module_from_spec(_sanitizer_spec)
    _sanitizer_spec.loader.exec_module(_sanitizer_module)

    sanitize_http = getattr(_sanitizer_module, "sanitize_http", None)
    classify_host = getattr(_sanitizer_module, "classify_host", None)
    if not callable(sanitize_http) or not callable(classify_host):
        raise ImportError(
            "External sanitizer must define callable sanitize_http() "
            "and classify_host() functions"
        )


BURP_URL = "http://127.0.0.1:9876"
MAX_OFFSET = 10000
TRUNCATION_MARKER = "... (truncated)"

server = Server(
    "cyberghost-sanitized-burp",
    version="0.1.0",
    instructions=(
        "Read-only Burp HTTP history access. "
        "Only sanitized, complete, in-scope records are returned. "
        "No active testing or request sending is available."
    ),
)


def error_result(message):
    return types.CallToolResult(
        content=[types.TextContent(text=message)],
        isError=True,
    )


async def list_tools(ctx, params):
    return types.ListToolsResult(
        tools=[
            types.Tool(
                name="get_sanitized_http_history",
                description=(
                    "Fetch one Burp HTTP history record, reject incomplete, "
                    "truncated, out-of-scope, or unknown-scope records, and "
                    "return sanitized in-scope JSON only."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "offset": {
                            "type": "integer",
                            "minimum": 0,
                            "maximum": MAX_OFFSET,
                            "description": "Zero-based Burp history offset.",
                        }
                    },
                    "required": ["offset"],
                    "additionalProperties": False,
                },
            ),
            types.Tool(
                name="get_sanitized_cyberghost_history",
                description=(
                    "Read existing Burp HTTP history records matching "
                    "CyberGhost, sanitize them, and return only records "
                    "classified as in_scope."
                ),
                inputSchema={
                    "type": "object",
                    "properties": {
                        "count": {"type": "integer", "minimum": 1, "maximum": 20},
                        "offset": {"type": "integer", "minimum": 0, "maximum": MAX_OFFSET},
                    },
                    "required": ["count", "offset"],
                    "additionalProperties": False,
                },
            )
        ]
    )


async def fetch_record(offset):
    async with sse_client(
        BURP_URL,
        timeout=5,
        sse_read_timeout=30,
    ) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            result = await session.call_tool(
                "get_proxy_http_history",
                arguments={"count": 1, "offset": offset},
            )

            if result.is_error:
                raise RuntimeError("Burp history request failed")

            text_blocks = [
                item.text
                for item in result.content
                if isinstance(item, types.TextContent)
            ]

            if len(text_blocks) != 1:
                raise ValueError("Unexpected Burp response")

            value = text_blocks[0].strip()

            if value == "Reached end of items":
                return None

            return json.loads(value)


CYBERGHOST_HISTORY_REGEX = (
    r"(?i)cyberghost(?:vpn)?\.com|cyberghost\.app"
)


async def fetch_history_records(count, offset):
    records = []

    async with sse_client(
        BURP_URL,
        timeout=5,
        sse_read_timeout=30,
    ) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            ids_result = await session.call_tool(
                "get_proxy_http_history_ids_regex",
                arguments={
                    "regex": CYBERGHOST_HISTORY_REGEX,
                    "count": count,
                    "offset": offset,
                },
            )

            if ids_result.is_error:
                raise RuntimeError("Burp history ID query failed")

            id_blocks = [
                item.text
                for item in ids_result.content
                if isinstance(item, types.TextContent)
            ]

            if len(id_blocks) != 1:
                raise ValueError("Unexpected Burp ID response")

            id_records = parse_history_items(id_blocks[0], max_items=count)

            for item in id_records:
                record_id = item.get("id") if isinstance(item, dict) else None

                if isinstance(record_id, bool) or not isinstance(record_id, int) or record_id <= 0:
                    records.append({"_fetch_failure": "invalid_record_id", "_fetch_detail": None})
                    continue

                try:
                    result = await session.call_tool(
                        "get_proxy_http_history_record",
                        arguments={"recordId": record_id},
                    )
                except Exception as exc:
                    records.append({
                        "_fetch_failure": "fetch_error",
                        "_fetch_detail": type(exc).__name__,
                    })
                    continue

                if result is None:
                    records.append({
                        "_fetch_failure": "fetch_error",
                        "_fetch_detail": "NoneResult",
                    })
                    continue

                if not hasattr(result, "is_error"):
                    records.append({
                        "_fetch_failure": "fetch_error",
                        "_fetch_detail": "MissingIsError",
                    })
                    continue

                if result.is_error:
                    records.append({"_fetch_failure": "fetch_error", "_fetch_detail": None})
                    continue

                if not hasattr(result, "content"):
                    records.append({
                        "_fetch_failure": "fetch_error",
                        "_fetch_detail": "MissingContent",
                    })
                    continue

                try:
                    text_blocks = [
                        block.text
                        for block in result.content
                        if isinstance(block, types.TextContent)
                    ]
                except TypeError:
                    records.append({
                        "_fetch_failure": "unexpected_response_format",
                        "_fetch_detail": "TypeError",
                    })
                    continue

                if len(text_blocks) != 1:
                    records.append({
                        "_fetch_failure": "unexpected_response_format",
                        "_fetch_detail": None,
                    })
                    continue

                try:
                    text_content = text_blocks[0].strip()
                    if not text_content or text_content[0] not in ("{", "["):
                        records.append({
                            "_fetch_failure": "parse_error",
                            "_fetch_detail": "non_json_response",
                        })
                        continue
                    record = json.loads(text_content)
                except json.JSONDecodeError:
                    records.append({
                        "_fetch_failure": "parse_error",
                        "_fetch_detail": "json.JSONDecodeError",
                    })
                    continue
                except ValueError:
                    records.append({
                        "_fetch_failure": "parse_error",
                        "_fetch_detail": "ValueError",
                    })
                    continue
                except TypeError:
                    records.append({
                        "_fetch_failure": "parse_error",
                        "_fetch_detail": "TypeError",
                    })
                    continue

                if not isinstance(record, dict):
                    records.append({"_fetch_failure": "non_dict_record", "_fetch_detail": None})
                    continue

                for field in ("requestBytes", "responseBytes"):
                    size = record.get(field)
                    if (
                        isinstance(size, bool)
                        or not isinstance(size, int)
                        or size < 0
                        or size > 30000
                    ):
                        record = {"_fetch_failure": "invalid_byte_size", "_fetch_detail": None}
                        break

                records.append(record)

    return records


def sanitize_in_scope_record(record, source_name):
    request, response = validate_record(record)

    sanitized, report = sanitize_http(
        request + "\n---RESPONSE---\n" + response,
        source_name=source_name,
    )

    classification = sanitized.get("host_classification")
    if classification == "in_scope":
        return {
            "status": "accepted",
            "sanitized": sanitized,
            "report": report,
        }
    if classification == "third_party":
        return {
            "status": "rejected",
            "reason": "out_of_scope",
            "sanitized": sanitized,
            "report": report,
        }
    return {
        "status": "rejected",
        "reason": "unknown_scope",
        "sanitized": sanitized,
        "report": report,
    }


def parse_history_items(raw_text, max_items=None):
    if not isinstance(raw_text, str):
        raise ValueError("Invalid history response")

    text = raw_text.strip()

    if text == "Reached end of items":
        return []

    decoder = json.JSONDecoder()
    records = []
    position = 0

    while position < len(text):
        while position < len(text) and text[position].isspace():
            position += 1

        if position >= len(text):
            break

        try:
            item, end = decoder.raw_decode(text, position)
        except json.JSONDecodeError as exc:
            raise ValueError("Invalid history JSON") from exc

        if not isinstance(item, dict):
            raise ValueError("History item must be a JSON object")

        records.append(item)
        if max_items is not None and len(records) > max_items:
            raise ValueError("History response exceeds requested item count")
        position = end

    return records


def validate_record(record):
    if not isinstance(record, dict):
        raise ValueError("Invalid history record")

    request = record.get("request")
    response = record.get("response")
    notes = record.get("notes")

    if not isinstance(request, str) or not isinstance(response, str):
        raise ValueError("Invalid HTTP fields")

    if not request.strip() or not response.strip():
        raise ValueError("Empty HTTP message")

    if "<no request>" in request.lower():
        raise ValueError("Missing request")

    if "<no response>" in response.lower():
        raise ValueError("Missing response")

    if TRUNCATION_MARKER in request or TRUNCATION_MARKER in response:
        raise ValueError("Truncated HTTP record")

    if isinstance(notes, str) and TRUNCATION_MARKER in notes:
        raise ValueError("Truncated history metadata")

    return request, response


async def call_tool(ctx, params):
    arguments = params.arguments or {}

    if params.name == "get_sanitized_http_history":
        offset = arguments.get("offset")

        if isinstance(offset, bool) or not isinstance(offset, int):
            return error_result("Offset must be an integer")

        if not 0 <= offset <= MAX_OFFSET:
            return error_result("Offset is outside the permitted range")

        try:
            record = await fetch_record(offset)

            if record is None:
                return error_result("No history record at this offset")

            result = sanitize_in_scope_record(
                record,
                source_name=f"burp_history_offset_{offset}",
            )

            if result["status"] != "accepted":
                # Do not return rejected sanitized data to the caller. The
                # scope decision is enforced at the MCP boundary.
                return error_result(
                    "Record rejected: host is outside the permitted scope "
                    "or its scope could not be established"
                )

            output = {
                "sanitized": result["sanitized"],
                "report": result["report"],
            }

            return types.CallToolResult(
                content=[
                    types.TextContent(
                        text=json.dumps(output, ensure_ascii=False)
                    )
                ]
            )

        except Exception as exc:
            if isinstance(exc, ValueError):
                return error_result(
                    "Record rejected: invalid or incomplete data"
                )

            return error_result("Sanitization pipeline failed")

    if params.name == "get_sanitized_cyberghost_history":
        count = arguments.get("count")
        offset = arguments.get("offset")

        if isinstance(count, bool) or not isinstance(count, int):
            return error_result("Count must be an integer")

        if not 1 <= count <= 20:
            return error_result("Count is outside the permitted range")

        if isinstance(offset, bool) or not isinstance(offset, int):
            return error_result("Offset must be an integer")

        if not 0 <= offset <= MAX_OFFSET:
            return error_result("Offset is outside the permitted range")

        try:
            records = await fetch_history_records(count, offset)
            accepted = []
            rejected = 0
            rejection_categories = {
                "out_of_scope": 0,
                "unknown_scope": 0,
                "validation_failure": 0,
                "invalid_record_id": 0,
                "fetch_error": 0,
                "unexpected_response_format": 0,
                "non_dict_record": 0,
                "invalid_byte_size": 0,
                "parse_error": 0,
            }
            diagnostic_details = {key: {} for key in rejection_categories}

            for index, record in enumerate(records):
                if isinstance(record, dict) and "_fetch_failure" in record:
                    category = record["_fetch_failure"]
                    rejection_categories[category] += 1
                    detail = record.get("_fetch_detail")
                    if detail:
                        diagnostic_details[category][detail] = (
                            diagnostic_details[category].get(detail, 0) + 1
                        )
                    rejected += 1
                    continue

                try:
                    result = sanitize_in_scope_record(
                        record,
                        source_name=f"cyberghost_history_offset_{offset + index}",
                    )
                    if result["status"] == "accepted":
                        accepted.append({
                            "sanitized": result["sanitized"],
                            "report": result["report"],
                        })
                    else:
                        category = result["reason"]
                        rejection_categories[category] += 1
                        rejected += 1
                except (ValueError, TypeError) as exc:
                    rejection_categories["validation_failure"] += 1
                    diagnostic_details["validation_failure"][type(exc).__name__] = (
                        diagnostic_details["validation_failure"].get(type(exc).__name__, 0) + 1
                    )
                    rejected += 1

            output = {
                "requested": count,
                "returned": len(accepted),
                "rejected": rejected,
                "rejection_categories": rejection_categories,
                "diagnostic_details": diagnostic_details,
                "records": accepted,
            }

            return types.CallToolResult(
                content=[
                    types.TextContent(
                        text=json.dumps(output, ensure_ascii=False)
                    )
                ]
            )

        except Exception as exc:
            if isinstance(exc, ValueError):
                return error_result("History response rejected")

            return error_result("CyberGhost history pipeline failed")

    return error_result("Unknown tool")


server.add_request_handler("tools/list", types.PaginatedRequestParams, list_tools)
server.add_request_handler("tools/call", types.CallToolRequestParams, call_tool)


async def main():
    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            server.create_initialization_options(),
        )


if __name__ == "__main__":
    import anyio
    anyio.run(main)
