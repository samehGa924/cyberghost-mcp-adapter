"""Configure test environment before test modules import adapter.

adapter.py imports the external `sanitizer` module at module load time,
reading `CYBERGHOST_EVIDENCE_ROOT` from the environment. To keep tests
portable and free of personal filesystem paths, we mock `sanitizer` in
`sys.modules` before any test module imports `adapter`.

No live Burp connection, no real Burp traffic, and no external sanitizer
file is required for unit tests.
"""

import os
import sys
from unittest.mock import MagicMock

# Use a non-personal, relative evidence root. The directory need not exist
# because the sanitizer is mocked in sys.modules below.
os.environ.setdefault("CYBERGHOST_EVIDENCE_ROOT", "evidence")
# Explicit opt-in for the in-memory test double; production never enables this.
os.environ["CYBERGHOST_ALLOW_TEST_SANITIZER_MOCK"] = "1"


def _mock_sanitize_http(raw, source_name="test"):
    """Mock sanitizer that classifies based on the host in the input string."""
    raw_lower = str(raw).lower()
    if ".cyberghost.app" in raw_lower:
        classification = "scope_uncertain"
    elif "cyberghost" in raw_lower:
        classification = "in_scope"
    else:
        classification = "third_party"
    return (
        {"host_classification": classification, "source": source_name},
        {"host_classification": classification, "status": "sanitized"},
    )


def _mock_classify_host(host):
    host_lower = str(host).lower()
    if host_lower.endswith(".cyberghost.app"):
        return "scope_uncertain"
    elif "cyberghost" in host_lower:
        return "in_scope"
    return "third_party"


# Mock the external sanitizer so adapter.py can import without a real
# sanitizer.py file on disk. adapter.py does:
#     from sanitizer import sanitize_http, classify_host
# at module level, so this must be in place before any test module
# imports `adapter`.
fake_sanitizer = MagicMock()
fake_sanitizer.sanitize_http = MagicMock(side_effect=_mock_sanitize_http)
fake_sanitizer.classify_host = MagicMock(side_effect=_mock_classify_host)
sys.modules["sanitizer"] = fake_sanitizer
