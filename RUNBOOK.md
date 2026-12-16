# CyberGhost Burp MCP Security Analysis Pipeline — Operational Runbook

## 1. Startup Order

1. **Burp Suite** must be running first — it exposes the MCP SSE endpoint at `127.0.0.1:9876`.
   - Command: `java -jar /path/to/burpsuite.jar --suppress-jre-check --disable-check-for-updates-dialog`
   - Verify: TCP connect to `127.0.0.1:9876` succeeds.

2. **Burp MCP Proxy** connects to Burp SSE and exposes MCP tools.
   - Command: `java -jar /path/to/mcp-server/libs/mcp-proxy-all.jar --sse-url http://127.0.0.1:9876`
   - Verify: 26 tools registered (via `tools/list`), no duplicates.

3. **Python Sanitized Adapter** connects to Burp SSE directly (not via Hermes `burp` proxy).
   - Command: `/path/to/.hermes/hermes-agent/venv/bin/python /path/to/cyberghost-mcp-adapter/src/adapter.py`
   - Verify: `list_tools` returns `get_sanitized_http_history` and `get_sanitized_cyberghost_history`.

4. **Hermes Agent** discovers MCP servers at startup.
   - Profile: `cybersec` (`/path/to/.hermes/profiles/cybersec/`).
   - Command: `hermes chat` (interactive) or `hermes chat -q "..." --oneshot` (single query).
   - Verify: `hermes mcp list` shows `cyberghost-sanitized-burp` as enabled.

## 2. MCP Connectivity Checks

### Check Burp SSE port
```bash
python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(3)
try:
    s.connect(('127.0.0.1', 9876))
    print('PORT 9876: OPEN')
except Exception as e:
    print('PORT 9876: CLOSED -', e)
finally:
    s.close()
"
```

### Check Burp MCP tool registration
Requires an active MCP client session. From Hermes:
```
hermes mcp list
```
Expected: `cyberghost-sanitized-burp` enabled, `all` tools.

### Check adapter tool registration (standalone, no Hermes)
```bash
cd /path/to/cyberghost-mcp-adapter
.venv/bin/python -c "
import sys, asyncio
sys.path.insert(0, 'src')
sys.path.insert(0, '/path/to/cyberghost-evidence')
from adapter import list_tools
async def main():
    r = await list_tools(None, None)
    print([t.name for t in r.tools])
asyncio.run(main())
"
```
Expected: `['get_sanitized_http_history', 'get_sanitized_cyberghost_history']`.

## 3. Adapter Startup

The adapter runs as a stdio MCP server:
```bash
/path/to/.hermes/hermes-agent/venv/bin/python /path/to/cyberghost-mcp-adapter/src/adapter.py
```

It imports `sanitize_http, classify_host` from `/path/to/cyberghost-evidence/sanitizer.py` via `sys.path`. The evidence root is configurable via `CYBERGHOST_EVIDENCE_ROOT` environment variable (default: `/path/to/cyberghost-evidence`).

The adapter connects to Burp SSE at `127.0.0.1:9876` on every tool call (no persistent connection).

## 4. Hermes MCP Verification

### Without model-backed session (configuration-level)
```bash
hermes mcp list
```
Expected output:
```
Name                    Transport                      Tools        Status
burp                    java -jar ...                  5 selected   ✓ enabled
cyberghost-sanitized-burp /path/to/...python ...     all          ✓ enabled
```

### With model-backed session (tool invocation)
Requires starting a Hermes session (uses configured NVIDIA model `nvidia/nemotron-3.5-super-vl-120b-a12b`):
```bash
hermes chat -q "Call get_sanitized_cyberghost_history with count=1 offset=0 and report the result" --oneshot
```

**Note:** Hermes MCP discovery happens at startup. No hot-reload — adding/removing servers requires restarting Hermes.

## 5. Test Execution

### Run full test suite
```bash
cd /path/to/cyberghost-mcp-adapter
.venv/bin/python -m pytest tests/ -W error::RuntimeWarning
```

Expected: **54 passed, 0 failed**.

### Test files
- `tests/test_adapter.py` — 16 tests: `validate_record`, `parse_history_items`, `sanitize_in_scope_record`.
- `tests/test_adapter_rejection_categories.py` — 23 tests: rejection categories + fetch markers.
- `tests/test_adapter_reliability.py` — 18 tests: registration, unknown tool, connection failures, successful processing, scope enforcement, main startup, configuration.

### Clean virtual environment setup
```bash
python3 -m venv /path/to/venv
/venv/bin/pip install -r /path/to/cyberghost-mcp-adapter/requirements.txt
/venv/bin/python -m pytest /path/to/cyberghost-mcp-adapter/tests/
```

Expected: **57 passed, 0 failed**.

`requirements.txt` pins direct dependencies only (`mcp==2.3.0`, `anyio==4.16.0`, `pytest==9.2.0`); transitive packages are resolver-managed.

## 6. Safe Shutdown

1. Stop Hermes (Ctrl+C or session exit).
2. Stop the Python adapter (Ctrl+C).
3. Stop the Burp MCP proxy (Ctrl+C).
4. Burp Suite may remain running if needed for other work.

No data is lost on shutdown — the adapter is stateless and connects per tool call.

## 7. Troubleshooting

| Symptom | Likely Cause | Resolution |
|---------|-------------|------------|
| `ModuleNotFoundError: No module named 'mcp'` | `mcp` package not installed | `pip install mcp` (use venv; PEP 668 blocks system install) |
| `hermes mcp list` shows server disabled | Config issue | Check `mcp_servers.<name>.enabled: true` in config.yaml |
| Tool call returns `is_error: True` | Burp unreachable or record invalid | Verify port 9876 is open; check record offset/count |
| `validation_failure` on valid-looking record | `validate_record` or `sanitize_http` rejected | May be truncation marker, `<no request>`, or sanitizer rejection — do not inspect raw content without approval |
| `parse_error: N` on records | Burp returned plain-text errors | Expected — Burp returns `"Record exceeds the permitted size"` / `"Response content type is not supported"` for oversized/unsupported records |
| RuntimeWarning: coroutine never awaited | Test mock issue | Test `sse_client` mocks must return an ACM, not an async coroutine |

### Hermes-Specific Troubleshooting
| Symptom | Resolution |
|---------|------------|
| `MCP SDK not available -- skipping MCP tool discovery` | Install `mcp` package in Hermes venv |
| `Failed to connect to MCP server 'X'` | Verify server command/binary exists; increase `connect_timeout` |
| Tools not appearing | Check `mcp_servers` YAML indentation; tool names use `mcp_{server}_{tool}` pattern |
| Connection keeps dropping | Hermes retries 5× with exponential backoff; verify server process |

## 8. Safety Rules

- **Never** send HTTP traffic through the adapter — read-only proxy history access only.
- **Never** print, log, or save raw HTTP requests, responses, cookies, authorization headers, tokens, or PII.
- **Never** modify `/path/to/cyberghost-evidence/sanitizer.py` without explicit approval.
- **Never** modify Hermes configuration unnecessarily.
- **Never** make NVIDIA API calls for local debugging or testing.
- **Always** run tests with `-W error::RuntimeWarning` to catch unawaited coroutines.
- **Always** preserve existing `*.bak`, `*.backup*` files — never overwrite or delete.
