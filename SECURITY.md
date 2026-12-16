# CyberGhost Burp MCP Security Analysis Pipeline — Security Documentation

## Scope Enforcement

### Classification Logic (sanitizer.py, `classify_host`)
| Classification | Condition | Action in adapter |
|----------------|-----------|-------------------|
| `in_scope` | `cyberghost.com`, `cyberghost.app`, `api.cyberghostvpn.com`, `*.cyberghostvpn.com`, `*.cyberghost.com` | Accepted, returned in sanitized output |
| `scope_uncertain` | `*.cyberghost.app` (e.g., DNS leak test hosts) | Rejected, reason `unknown_scope` |
| `third_party` | Everything else | Rejected, reason `out_of_scope` |

### Scope Checks in Adapter
- Every record passes through `sanitize_in_scope_record()` which calls `classify_host()`.
- Only `in_scope` records are added to the `records` (accepted) array.
- Rejected records increment `rejection_categories["out_of_scope"]` or `["unknown_scope"]`.
- Accounting invariant: `rejected == sum(rejection_categories.values())` — verified in tests.

### Active Testing
- `host_scope_allows_active_testing(host)` returns `True` only for `in_scope` hosts.
- The adapter **never** sends HTTP traffic — it is read-only proxy history access only.
- `active_testing_approval_required: true` is always set in sanitized output, regardless of classification.
- No active testing approval is implied by `in_scope` classification.

## Sanitization Behavior

### Sanitizer (`sanitize_http`)
Input format: `request\n\n---RESPONSE---\n\nresponse` (HTTP request, separator, HTTP response).

Redactions applied:
- Cookie / Set-Cookie / Authorization / Proxy-Authorization headers → `[REDACTED_HEADER_*]`
- JWTs, secrets (sk-, AKIA-, ghp-*), emails, phones, IPs → `[REDACTED_*]`
- Sensitive JSON keys (cookie, authorization, token, password, secret, etc.) → `[REDACTED_FIELD_*]`
- Query parameter values → redacted; sensitive query key names → `[REDACTED_QUERY_*]`

Fail-closed conditions (raises `ValueError`):
- Missing `\n---RESPONSE---\n` separator
- HTTP message without header/body separator
- Missing or invalid start line
- Malformed HTTP headers
- Invalid HTTP start line
- Ambiguous or missing Host header
- Malformed URL query string
- Response appears to be JSON but is malformed
- Response status missing
- Residual sensitive data detected in sanitized output

### Adapter-Level Sanitization Guards
- `validate_record`: rejects non-dict, non-string fields, empty messages, `<no request>`, `<no response>`, truncation markers (`... (truncated)`).
- Byte-size guard: `requestBytes`/`responseBytes` must be int 0–30000, not bool.
- JSON parse guard: response text must start with `{` or `[`, then `json.loads`; plain-text errors are classified `parse_error` → `non_json_response`.

## Fail-Closed Handling

| Failure Mode | Adapter Behavior | `is_error` |
|--------------|-----------------|------------|
| Invalid tool name | `error_result("Unknown tool")` | `True` |
| Invalid arguments (type/range) | `error_result("<description>")` | `True` |
| Burp connection refused/timeout | `error_result(...)` via exception handler | `True` |
| Burp returns `is_error=True` | record marked `fetch_error` | `False` (tool call succeeded, record failed) |
| Burp returns plain-text error | record marked `parse_error` → `non_json_response` | `False` |
| `validate_record` raises `ValueError` | record marked `validation_failure` | `False` |
| `sanitize_http` raises `ValueError` | record marked `validation_failure` | `False` |
| Valid in-scope record | sanitized JSON returned | `False` |

Tool-level errors (`get_sanitized_*`) return `CallToolResult` with `is_error=True` and a single `TextContent` block containing a plain-text message (never JSON).
Record-level errors return `is_error=False` with the rejection captured in `rejection_categories`.

## Sensitive-Data Protection

### What Is Never Exposed
- Raw HTTP request lines, headers, or bodies
- Cookies, Set-Cookie headers
- Authorization headers / Bearer tokens
- API keys, secrets, credentials
- Personal information (emails, phones, IPs)
- Raw response content

### What Is Exposed (Sanitized Metadata Only)
- Host classification (`in_scope` / `out_of_scope` / `unknown_scope`)
- Method, path, status code, response content type
- Query parameter names (not values)
- Response JSON structure (types only, no values)
- Sanitization placeholders (`[REDACTED_*]`)
- Rejection categories and counts

### Verification
- Test `test_no_raw_http_in_output` asserts `cookie:`, `authorization:`, `set-cookie:`, `secret=`, `bearer` do not appear in tool output.
- Sanitizer raises `ValueError` if residual sensitive patterns remain in serialized output (`sanitizer.py` lines ~281–282).

## Error and Rejection Categories

| Category | Source | Meaning |
|----------|--------|---------|
| `out_of_scope` | `classify_host` → `third_party` | Host not in CyberGhost scope |
| `unknown_scope` | `classify_host` → `scope_uncertain` or missing | Host scope uncertain |
| `validation_failure` | `validate_record` or `sanitize_http` raised ValueError/TypeError | Record invalid or unsanitizable |
| `invalid_record_id` | ID from Burp not a positive int | Invalid record reference |
| `fetch_error` | Burp `get_proxy_http_history_record` returned `is_error` or exception | Record fetch failed |
| `unexpected_response_format` | Not exactly one TextContent block | Malformed Burp response |
| `non_dict_record` | Parsed JSON is not a dict | Record not an object |
| `invalid_byte_size` | requestBytes/responseBytes out of range | Oversized or invalid byte count |
| `parse_error` | JSON parse failed or non-JSON text | Record not valid JSON |

## Active Testing Approval Requirements

- `host_scope_allows_active_testing()` returns `True` only for `in_scope` hosts — **this is scope classification only, not approval to send traffic**.
- The adapter performs **no active testing** — it is strictly read-only proxy history access.
- Any active testing would require separate explicit approval and is outside the scope of this adapter.
- `active_testing_approval_required: true` is set on every sanitized record output as a reminder.

## Error Message Safety

Pipeline failure messages do not include internal exception type names (e.g., `"Sanitization pipeline failed"`, not `"Sanitization pipeline failed (ValueError)"`). This avoids leaking implementation details.

## Boundaries

- The external sanitizer at `/path/to/cyberghost-evidence/sanitizer.py` is **not modified** and is treated as a read-only dependency.
- Hermes configuration is not modified unnecessarily.
- No NVIDIA API calls are made for local debugging or testing.
