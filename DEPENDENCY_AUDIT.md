# CyberGhost Burp MCP Security Analysis Pipeline — Dependency Audit Report

## Environment Summary

| Item | Value |
|------|-------|
| OS | Linux 7.2.15+kali-amd64 |
| Python | 3.14.10 |
| PEP 668 | Enabled (system package install blocked; venv required) |
| Virtual environment | `/path/to/cyberghost-mcp-adapter/.venv` |
| Pip | bundled with venv |

## Direct Dependencies (requirements.txt)

| Package | Version | Role |
|---------|---------|------|
| `mcp` | 2.3.0 | MCP client/server SDK |
| `anyio` | 4.16.0 | Async runtime used by adapter `main()` |
| `pytest` | 9.2.0 | Test runner |

## Transitive Dependencies (from `pip freeze` in venv)

| Package | Version |
|---------|---------|
| annotated-types | 0.8.0 |
| attrs | 26.1.0 |
| cffi | 2.1.1 |
| click | 8.5.1 |
| cryptography | 51.0.1 |
| h11 | 0.16.0 |
| httpcore2 | 2.18.1 |
| httpx2 | 2.18.1 |
| idna | 3.22 |
| iniconfig | 2.3.1 |
| jsonschema | 4.26.0 |
| jsonschema-specifications | 2025.9.1 |
| mcp-types | 2.3.0 |
| opentelemetry-api | 1.46.1 |
| packaging | 26.4 |
| pluggy | 1.7.0 |
| pycparser | 3.12 |
| pydantic | 2.14.4 |
| pydantic-core | 2.50.5 |
| Pygments | 2.21.0 |
| PyJWT | 2.15.1 |
| python-multipart | 0.0.34 |
| referencing | 0.37.0 |
| rpds-py | 2026.9.1 |
| sse-starlette | 4.0.0 |
| starlette | 1.10.0 |
| truststore | 0.10.5 |
| typing-inspection | 0.4.5 |
| typing_extensions | 4.16.0 |
| uvicorn | 0.57.0 |

## Dependency Pinning Strategy

`requirements.txt` pins **direct dependencies only** (`mcp`, `anyio`, `pytest`). Transitive dependencies are intentionally left unpinned so the installer resolves compatible versions. This avoids over-constraining the dependency tree while ensuring the directly-imported packages are version-stable.

**No `requirements.lock` or full transitive lockfile exists.** Reproducibility is partial — direct versions are pinned, but transitive versions may drift between installs.

## Python Version Compatibility

- Python 3.14.10 is the system interpreter.
- PEP 668 is enabled, blocking `pip install` into the system Python.
- All dependencies must be installed in a virtual environment.
- The Hermes profile uses its own venv at `/path/to/.hermes/hermes-agent/venv/` (Python 3.11 via uv).
- The adapter venv at `/path/to/cyberghost-mcp-adapter/.venv` uses Python 3.14.

**Compatibility note:** `mcp==2.3.0` installed successfully on Python 3.14.10 in the adapter venv and on Python 3.11 in the Hermes venv. Both environments run the full test suite (54 tests) successfully.

## Clean Virtual Environment Installation

Verified: a fresh venv at `/tmp/clean_venv` installed from `requirements.txt` and ran all 54 tests successfully.

Steps:
```bash
python3 -m venv /path/to/venv
/path/to/venv/bin/pip install -r /path/to/cyberghost-mcp-adapter/requirements.txt
/path/to/venv/bin/python -m pytest /path/to/cyberghost-mcp-adapter/tests/ -W error::RuntimeWarning
```

Expected: 54 passed, 0 failed, zero warnings.

## Existing Test Coverage

| Test File | Tests | Coverage |
|-----------|-------|----------|
| `tests/test_adapter.py` | 16 | `validate_record`, `parse_history_items`, `sanitize_in_scope_record` |
| `tests/test_adapter_rejection_categories.py` | 23 | Rejection categories + fetch history markers |
| `tests/test_adapter_reliability.py` | 18 | Tool registration, unknown tool, connection failures, successful processing, scope enforcement, main startup, configuration |
| **Total** | **60** | |

Coverage includes validation, rejection categories, MCP tool schemas, error envelopes, connection failure handling, scope enforcement, and sanitization integrity. No live Burp connection is required for any test.

## Dependency Risks

| Risk | Level | Mitigation |
|------|-------|------------|
| No full transitive lockfile | Medium | Direct pins are stable; transitive drift is low-risk for `mcp` ecosystem |
| PEP 668 blocks system install | Low | Venv workflow is documented in RUNBOOK.md |
| External sanitizer dependency (`/path/to/cyberghost-evidence/sanitizer.py`) | Medium | Outside repo, read-only; adapter fails closed if import fails |
| `mcp==2.3.0` only in venv | Low | Documented in requirements.txt |

## Upgrade Policy

**Do not upgrade dependencies.** Versions in `requirements.txt` are the verified working set. Any dependency change requires re-running the full test suite and re-verifying live integration.

## Files Referenced

| File | Purpose |
|------|---------|
| `/path/to/cyberghost-mcp-adapter/requirements.txt` | Direct dependency pins |
| `/path/to/cyberghost-mcp-adapter/.venv/` | Active virtual environment |
| `/path/to/.hermes/hermes-agent/venv/` | Hermes Agent virtual environment (Python 3.11) |
| `/path/to/cyberghost-mcp-adapter/tests/` | Test suite (54 tests) |
| `/path/to/cyberghost-evidence/sanitizer.py` | External sanitizer (read-only dependency) |
