# Dependency and CI Security Audit

## Scope

This repository contains the adapter and its test suite. The sanitizer module is an external runtime dependency and is not included in this repository, so this document does not claim to audit that module.

## Declared direct dependencies

Source: `requirements.txt`.

| Package | Pinned version | Purpose |
|---|---:|---|
| `mcp` | `2.3.0` | MCP client/server SDK |
| `anyio` | `4.16.0` | Async runtime dependency |
| `pytest` | `9.2.0` | Test runner |

The repository does not currently include a complete transitive lockfile. A fresh installation may therefore resolve different compatible transitive versions over time.

## Automated checks

GitHub Actions workflow: [Python security and tests](.github/workflows/python-tests.yml).

The workflow runs on Python 3.11, 3.12, and 3.13 and performs:

1. Python bytecode compilation for `src` and `tests`.
2. The pytest suite, with RuntimeWarnings promoted to errors.
3. Bandit static analysis against `src` (medium severity and above).
4. `pip-audit` against the declared requirements.

The workflow run associated with the current improvement branch completed successfully for all three Python versions on 2026-12-16. This is evidence that the configured checks passed for that commit; it is not a guarantee that the project is vulnerability-free.

## Reproduction

From the repository root:

```bash
python -m venv .venv
# Linux/macOS
. .venv/bin/activate
# Windows PowerShell
# .venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip install bandit pip-audit
python -m compileall -q src tests
python -m pytest -q -W error::RuntimeWarning
bandit -q -r src -ll
pip-audit -r requirements.txt
```

## Remaining limitations and risks

- **External sanitizer:** `sanitizer.py` is not present in this repository. Its host-classification and redaction logic must be reviewed and tested independently before relying on the adapter with real traffic.
- **Transitive dependency drift:** direct dependencies are pinned, but transitive dependencies are not locked. Consider adopting a generated lockfile when the supported installation workflow is finalized.
- **Mock-based tests:** tests exercise adapter behavior with mocked Burp and sanitizer components. They do not establish live integration correctness or validate the external sanitizer.
- **Point-in-time audit:** dependency audit results can change as new vulnerability advisories are published. Re-run CI before releases and after dependency changes.

## Audit boundary

This report describes checks configured in this repository and the observed CI result for the referenced commit. It does not certify the adapter, the external sanitizer, Burp Suite, or any deployment as secure.
