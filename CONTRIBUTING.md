# Contributing

Thanks for considering a contribution.

## Before opening a change

- Read `README.md`, `ARCHITECTURE.md`, `SECURITY.md`, `LIMITATIONS.md`, and `THREAT_MODEL.md`.
- Keep the adapter read-only. Do not add request sending, replay, scanning, or traffic generation.
- Treat the external sanitizer as a security-critical dependency.
- Never add real HTTP traffic, credentials, cookies, tokens, private evidence, or personal data to tests or commits.

## Development setup

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

Provide the external sanitizer module through `CYBERGHOST_EVIDENCE_ROOT` for local execution. Unit tests mock that dependency and do not require live Burp.

## Tests

```bash
python -m pytest -q -W error::RuntimeWarning
```

Add regression tests for security-sensitive behavior. In particular, every MCP tool that returns HTTP records must reject third-party, unknown-scope, malformed, and unsanitizable records.

## Pull requests

- Explain the problem and the behavior change.
- Include tests and relevant documentation updates.
- State which tests were run and their results.
- Keep changes focused and avoid unrelated refactoring.
- Do not claim a security fix is complete without a reproducible regression test.

## Responsible security reports

Do not publish sensitive traffic or exploit details involving third-party systems. Use the repository's security reporting instructions and only test systems for which you have explicit authorization.
