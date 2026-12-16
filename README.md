# CyberGhost Sanitized Burp MCP Adapter

A read-only Model Context Protocol (MCP) adapter that retrieves existing Burp Suite HTTP proxy history, validates records, passes them through an external sanitizer, and returns only records explicitly classified as in scope.

**No active scanning, exploitation, request sending, replay, or traffic generation is implemented.** This project is an integration and data-processing layer, not a vulnerability scanner.

## Security behavior

Both record-returning tools apply the same validation, sanitization, and scope gate:

- `get_sanitized_http_history`: retrieves one record by Burp history offset.
- `get_sanitized_cyberghost_history`: retrieves a batch of CyberGhost-related history records.

A record is returned only when the sanitizer classifies its host as `in_scope`. Third-party, uncertain, missing, or unrecognized classifications are rejected. Sanitizer failures and invalid records fail closed; there is no raw-traffic fallback.

The external sanitizer is required and is not included in this repository. Its correctness and configuration remain security-critical dependencies.

## Architecture

```text
Burp Suite proxy history
        | MCP over SSE (localhost)
        v
Python adapter
  1. Fetch existing history
  2. Validate record structure and completeness
  3. Sanitize HTTP request and response
  4. Require explicit in-scope classification
        |
        v
MCP client receives sanitized in-scope data only
```

See [ARCHITECTURE.md](ARCHITECTURE.md), [THREAT_MODEL.md](THREAT_MODEL.md), [SECURITY.md](SECURITY.md), and [LIMITATIONS.md](LIMITATIONS.md).

## Requirements

- Python 3.11 or newer (CI currently tests 3.11, 3.12, and 3.13).
- Burp Suite with the required MCP/SSE history tools available at `http://127.0.0.1:9876`.
- The external `sanitizer.py` module providing `sanitize_http()` and `classify_host()`.

## Installation

```bash
git clone https://github.com/samehGa924/cyberghost-mcp-adapter.git
cd cyberghost-mcp-adapter
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

Set the path containing the external sanitizer:

```bash
export CYBERGHOST_EVIDENCE_ROOT="/path/to/your/evidence/directory"
```

The adapter fails at startup if the sanitizer cannot be imported.

## Run

```bash
python src/adapter.py
```

The server uses stdio for MCP client communication and connects to the local Burp SSE endpoint for each history request.

## Tests

```bash
python -m pytest -q -W error::RuntimeWarning
```

Tests use mocked Burp and sanitizer dependencies. They do not require a live Burp instance and do not prove the security of a production deployment. GitHub Actions runs the suite on Python 3.11–3.13.

## Security model

- **Read-only:** no request sending, replay, active testing, or traffic generation.
- **Sanitize before disclosure:** raw HTTP traffic is never returned by the adapter.
- **Explicit scope gate:** only `in_scope` classifications are accepted.
- **Fail closed:** unknown scope, invalid data, and sanitizer failures return errors.
- **Untrusted content:** HTTP traffic is data, not trusted instructions for an AI client.

Read [THREAT_MODEL.md](THREAT_MODEL.md) before using the adapter with real traffic.

## Limitations

- The external sanitizer is not distributed here and must be reviewed independently.
- Unit tests use mocks; live Burp/SSE integration requires a separately authorized environment.
- Scope accuracy depends on the sanitizer's classification policy.
- This adapter does not identify vulnerabilities or establish that a target is secure.

## License

MIT. See [LICENSE](LICENSE).
