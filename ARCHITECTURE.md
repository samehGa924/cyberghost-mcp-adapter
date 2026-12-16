# CyberGhost Burp MCP Security Analysis Pipeline — Architecture

## Overview

The CyberGhost pipeline is a read-only MCP (Model Context Protocol) system that provides
sanitized access to Burp Suite proxy history records for CyberGhost-scoped hosts. It is
designed for defensive security analysis only — no active testing, request sending, or
traffic generation.

## Components

### 1. Burp Suite
- **Role:** Source of HTTP proxy history records.
- **Process:** `java -jar /path/to/burpsuite.jar` (observed process ID varies by session).
- **Listens on:** `127.0.0.1:9876` (SSE/MCP endpoint).
- **Access:** Read-only proxy history. No request sending, replay, or modification.

### 2. Burp MCP Server (mcp-proxy-all.jar)
- **Role:** Exposes Burp Suite functionality over MCP via SSE.
- **Command:** `java -jar /path/to/mcp-server/libs/mcp-proxy-all.jar --sse-url http://127.0.0.1:9876`
- **Source project:** `/path/to/mcp-server/` (Gradle/Kotlin, Montoya API).
- **Registered history tools:** `get_proxy_http_history`, `get_proxy_http_history_ids_regex`, `get_proxy_http_history_record`, `get_proxy_http_history_regex`.
- **Hermes config:** `mcp_servers.burp`, enabled, tools restricted to `url_encode, url_decode, base64_encode, base64_decode, generate_random_string` (history tools NOT included via Hermes `include` filter — the cyberghost adapter connects directly to Burp SSE).
- **Kotlin source contract:** `GetProxyHttpHistoryRecordResult` serializes `{id, request, response, notes, requestBytes, responseBytes, mimeType}`. Error cases return plain-text strings (e.g., `"Record exceeds the permitted size"`, `"Response content type is not supported"`) with `isError=False`.

### 3. Python Sanitized Adapter (src/adapter.py)
- **Role:** MCP server that connects to Burp SSE, retrieves history records, sanitizes them,
  and returns only in-scope CyberGhost records.
- **Command:** `/path/to/.hermes/hermes-agent/venv/bin/python /path/to/cyberghost-mcp-adapter/src/adapter.py`
- **Registered tools:**
  - `get_sanitized_http_history` (required: `offset`, range 0–10000)
  - `get_sanitized_cyberghost_history` (required: `count` 1–20, `offset` 0–10000)
- **External dependency:** imports `sanitize_http, classify_host` from `/path/to/cyberghost-evidence/sanitizer.py` (outside this repo, read-only).
- **MCP response contract:** `CallToolResult` with single `TextContent` block; `is_error=True` on failures (plain-text message, not JSON); `is_error=False` on success (sanitized JSON).
- **Hermes tool names:** `mcp__cyberghost_sanitized_burp__get_sanitized_http_history`, `mcp__cyberghost_sanitized_burp__get_sanitized_cyberghost_history`.

### 4. External Sanitizer (/path/to/cyberghost-evidence/sanitizer.py)
- **Role:** Fail-closed HTTP sanitization and scope classification.
- **Location:** `/path/to/cyberghost-evidence/sanitizer.py` (outside this repo, not modified).
- **Scope classification:** `in_scope` (cyberghost.com/app + subdomains), `scope_uncertain` (`.cyberghost.app`), `third_party` (everything else).
- **Redaction:** cookies, authorization headers, JWTs, secrets, emails, phones, IPs, sensitive JSON keys → replaced with `[REDACTED_*]` placeholders.
- **Fail-closed:** raises `ValueError` on missing separator, malformed HTTP, ambiguous headers, malformed JSON, response status missing, or residual sensitive data in output.

### 5. Hermes Agent
- **Role:** MCP client that discovers and invokes adapter tools for security analysis.
- **Profile:** `cybersec` (`/path/to/.hermes/profiles/cybersec/`).
- **Config:** `~/.hermes/profiles/cybersec/config.yaml`, `mcp_servers` section.
- **Model:** `nvidia/nemotron-3.5-super-vl-120b-a12b` (NVIDIA provider).
- **Discovery:** `discover_mcp_tools()` runs at Hermes startup; tool names prefixed `mcp_{server}_{tool}`.
- **No hot-reload:** adding/removing MCP servers requires restarting Hermes.

## Data Flow

```
Burp Suite (proxy history)
        │ SSE MCP (127.0.0.1:9876)
        ▼
Python Sanitized Adapter (src/adapter.py)
        │ 1. validate_record(request, response, notes)
        │ 2. sanitize_http(request + "\n---RESPONSE---\n" + response)
        │ 3. classify_host(host) → in_scope / scope_uncertain / third_party
        ▼
Sanitized JSON (single TextContent block, is_error flag)
        │
        ▼
Hermes MCP Client (tool call via mcp__cyberghost_sanitized_burp__*)
        │
        ▼
Security analysis (local reasoning, no NVIDIA API for reasoning)
```

## Trust Boundaries

| Boundary | Direction | Trust Level |
|----------|-----------|-------------|
| Burp → Adapter | SSE MCP | Burp is trusted source of raw history; adapter validates everything |
| Adapter → Sanitizer | In-process call | Sanitizer is fail-closed; raises on any anomaly |
| Sanitizer → Adapter output | Return value | Sanitized output only; raw HTTP never crosses |
| Adapter → Hermes | MCP CallToolResult | `is_error` flag + single TextContent; no raw data |
| Hermes → Analyst | Local reasoning | No NVIDIA API call needed for reasoning on sanitized data |

## Trust Assumptions

- Burp Suite is running and accessible at `127.0.0.1:9876`.
- The external sanitizer at `/path/to/cyberghost-evidence/sanitizer.py` is intact and unmodified.
- The `mcp` Python package is installed (v2.3.0 verified).
- No active testing or traffic generation is performed.
