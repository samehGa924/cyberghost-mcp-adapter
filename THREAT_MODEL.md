# Threat Model

## Purpose and scope

This document describes the security boundaries of the read-only adapter that exposes sanitized Burp Suite HTTP history to MCP clients. It is a design-level threat model, not a certification or a claim that all threats have been eliminated.

## Assets

- HTTP request and response contents held in Burp history.
- Credentials, cookies, session identifiers, tokens, and personal data that may appear in traffic.
- Scope decisions that determine which records may be disclosed to an MCP client.
- Integrity of the adapter's validation and sanitization pipeline.

## Trust boundaries

1. Burp Suite and its MCP/SSE interface are an external data source.
2. The adapter parses and validates Burp responses.
3. The external sanitizer is a security-critical dependency and is not included in this repository.
4. The adapter exposes the resulting data across the MCP server boundary to a connected client.

## Threats and mitigations

| Threat | Potential impact | Mitigation / required control |
|---|---|---|
| Out-of-scope host in generic history | Disclosure of unrelated traffic to an MCP client | Apply the same in-scope classification gate to every tool that returns HTTP records; reject third-party and unknown classifications. |
| Sanitizer exception or malformed output | Sensitive data may bypass redaction | Fail closed; return an error and never fall back to raw traffic. |
| Truncated or malformed Burp record | Incomplete parsing or misleading analysis | Validate record shape and reject truncation markers. |
| Malicious or unexpected Burp response | Parser errors or resource misuse | Validate response type, JSON shape, IDs, and byte-size fields. |
| Secrets in HTTP messages | Credential or session leakage | Delegate redaction to the external sanitizer; verify its configuration and behavior independently. |
| Compromised or misconfigured sanitizer | Sensitive data may be incorrectly classified or redacted | Treat the sanitizer as trusted security-critical code; pin/review its version and test it with representative secret fixtures. |
| Incorrect scope configuration | False acceptance or rejection | Maintain an explicit, reviewed scope policy; unknown scope must be rejected. |
| MCP client treats tool output as trusted instructions | Prompt injection or unsafe downstream actions | Treat HTTP content as untrusted data; clients must not execute instructions embedded in traffic. |

## Security invariants

- No raw HTTP request or response is returned by this adapter.
- Every record-returning tool must apply validation, sanitization, and scope enforcement.
- Only records explicitly classified as `in_scope` may be returned.
- `third_party`, `scope_uncertain`, missing, or unrecognized classifications are rejected.
- Sanitization or classification failures must not trigger a raw-data fallback.
- The adapter remains read-only and does not send, replay, or modify HTTP requests.

## Out of scope

- Security of the Burp installation, operating system, or MCP client.
- Correctness of the external sanitizer implementation beyond its integration contract.
- Vulnerability discovery in target applications.
- Authorization to test any particular organization or domain.

## Validation

Run the local test suite with:

```bash
python -m pytest -q -W error::RuntimeWarning
```

The tests use mocks and do not establish the security of a live Burp/SSE deployment. Review the external sanitizer and perform authorized integration testing before relying on this adapter with real traffic.
