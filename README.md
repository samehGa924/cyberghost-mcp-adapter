# CyberGhost Sanitized Burp MCP Adapter

A read-only MCP (Model Context Protocol) server that provides sanitized access to
Burp Suite HTTP proxy history records for CyberGhost-scoped hosts. Designed for
defensive security analysis — no active testing, request sending, or traffic generation.

## Table of Contents

- [Purpose](#purpose)
- [Architecture](#architecture)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [Testing](#testing)
- [Limitations](#limitations)
- [Security Boundaries](#security-boundaries)

## Purpose

This adapter exposes two MCP tools over stdio:

1. **`get_sanitized_http_history`** — Fetch one Burp HTTP history record by offset,
   reject incomplete/truncated records, return sanitized JSON only.
2. **`get_sanitized_cyberghost_history`** — Read Burp HTTP history records matching
   CyberGhost hosts, sanitize them, and return only records classified as `in_scope`.

The adapter connects to Burp's MCP/SSE endpoint, retrieves history records, validates
and sanitizes them through an external sanitizer, and returns only sanitized,
in-scope data. The external sanitizer is responsible for removing sensitive data
such as cookies, authorization headers, tokens, and secrets. The adapter relies on
the sanitizer's correctness and configuration; sanitizer correctness is a security
dependency.

## Architecture

```
Burp Suite (proxy history)
        │ SSE MCP (http://127.0.0.1:9876)
        ▼
Python Sanitized Adapter (src/adapter.py)
        │ 1. validate_record(request, response, notes)
        │ 2. sanitize_http(request + "\n---RESPONSE---\n" + response)
        │ 3. classify_host(host) → in_scope / scope_uncertain / third_party
        ▼
Sanitized JSON (single TextContent block, is_error flag)
        │
        ▼
MCP Client (e.g., Hermes Agent)
```

### Components

| Component | Responsibility |
|-----------|---------------|
| Burp Suite | Source of HTTP proxy history records |
| Burp MCP Server | Exposes Burp functionality over MCP via SSE |
| Python Sanitized Adapter | Retrieves, validates, sanitizes, filters history records |
| External Sanitizer | Fail-closed HTTP sanitization and scope classification |
| MCP Client (Hermes) | Discovers and invokes adapter tools |

## Prerequisites

- **Burp Suite** running with MCP over SSE at `http://127.0.0.1:9876`
- **Python 3.10+** with `venv` support
- **mcp** Python package (v2.3.0 verified)
- **External sanitizer** — `sanitizer.py` with `sanitize_http()` and `classify_host()`
  functions. This is a **required dependency** and is **not included** in this
  repository. It must be available at the path configured via
  `CYBERGHOST_EVIDENCE_ROOT`.

## Installation

```bash
# Clone or copy this repository
cd /path/to/cyberghost-mcp-adapter

# Create a virtual environment
python3 -m venv .venv

# Install dependencies
.venv/bin/pip install -r requirements.txt
```

## Configuration

### CYBERGHOST_EVIDENCE_ROOT

The adapter imports `sanitize_http` and `classify_host` from an external sanitizer
module. Set `CYBERGHOST_EVIDENCE_ROOT` to the directory containing your sanitizer:

```bash
export CYBERGHOST_EVIDENCE_ROOT="/path/to/your/evidence/directory"
```

The default value is a relative `evidence` directory. If the directory does not exist,
the adapter raises `ImportError` at startup (fail-closed).

### Hermes MCP Configuration

If using Hermes Agent, add to your profile `config.yaml`:

```yaml
mcp_servers:
  cyberghost-sanitized-burp:
    command: /path/to/venv/bin/python
    args:
      - /path/to/cyberghost-mcp-adapter/src/adapter.py
    enabled: true
```

## Usage

### Starting the adapter

```bash
CYBERGHOST_EVIDENCE_ROOT=/path/to/evidence \
  .venv/bin/python src/adapter.py
```

The adapter runs as a stdio MCP server. It connects to Burp SSE at
`http://127.0.0.1:9876` on each tool call.

### Calling tools

Through any MCP client:

```
get_sanitized_http_history
  Arguments: {"offset": 0}
  Returns: sanitized JSON with "sanitized" and "report" keys

get_sanitized_cyberghost_history
  Arguments: {"count": 5, "offset": 0}
  Returns: sanitized JSON with requested/returned/rejected counts,
           rejection_categories, and accepted records
```

## Testing

```bash
.venv/bin/python -m pytest -q -W error::RuntimeWarning
```

Expected: **57 passed**, 0 failed, zero warnings.

### Test files

| File | Tests | Coverage |
|------|-------|----------|
| `tests/test_adapter.py` | 16 | `validate_record`, `parse_history_items`, `sanitize_in_scope_record` |
| `tests/test_adapter_rejection_categories.py` | 23 | Rejection categories + fetch markers |
| `tests/test_adapter_reliability.py` | 18 | Registration, unknown tool, connection failures, successful processing, scope enforcement, main startup, configuration |

No live Burp connection is required — all tests use mocks.

## Limitations

- No live in-scope traffic: Burp's proxy history may contain zero CyberGhost-matching
  records. Two records were observed in validation; no vulnerability can be
  established from HTTP 403 status codes alone.
- Unresolved `validation_failure`: one valid CyberGhost JSON record was rejected
  during live validation; the exact failing stage could not be identified read-only.
- Burp returns plain-text errors for oversized/unsupported records; these are
  categorized as `parse_error` → `non_json_response`.
- No `requirements.lock`: transitive dependency versions may drift between installs.

## Security Boundaries

- **Read-only only:** No active testing, request sending, replay, or traffic generation.
- **Sensitive data protection relies on the external sanitizer:** The adapter
  delegates redaction of cookies, authorization headers, tokens, secrets, and PII
  to the sanitizer at `CYBERGHOST_EVIDENCE_ROOT`. Sanitizer correctness and
  configuration are security dependencies; the adapter does not perform its own
  secret detection.
- **Fail-closed:** Invalid records, sanitizer failures, and connection errors are
  rejected rather than potentially leaking data.
- **Scope enforcement:** Only `in_scope` CyberGhost hosts are accepted; all others
  are rejected with appropriate categories.
- **External sanitizer is required:** The sanitizer at `CYBERGHOST_EVIDENCE_ROOT` is
  not included in this repository and must be provided separately.

## Files Not Included

The following are **not part of this repository**:

- `/path/to/evidence/sanitizer.py` — external sanitizer (required dependency)
- Burp Suite installation
- Hermes Agent installation
- Any private evidence, raw HTTP traffic, or credentials
