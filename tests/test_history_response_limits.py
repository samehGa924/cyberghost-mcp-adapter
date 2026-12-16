"""Regression tests for bounding Burp history ID responses."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from adapter import parse_history_items


class ParseHistoryItemsLimitTests(unittest.TestCase):
    def test_accepts_response_at_requested_limit(self):
        raw = '{"id": 1}\n{"id": 2}'
        self.assertEqual(
            parse_history_items(raw, max_items=2),
            [{"id": 1}, {"id": 2}],
        )

    def test_rejects_response_over_requested_limit(self):
        raw = '{"id": 1}\n{"id": 2}\n{"id": 3}'
        with self.assertRaisesRegex(ValueError, "exceeds requested item count"):
            parse_history_items(raw, max_items=2)

    def test_rejects_response_when_limit_is_zero(self):
        with self.assertRaisesRegex(ValueError, "exceeds requested item count"):
            parse_history_items('{"id": 1}', max_items=0)

    def test_preserves_unbounded_parser_behavior_when_limit_omitted(self):
        raw = '{"id": 1}\n{"id": 2}'
        self.assertEqual(
            parse_history_items(raw),
            [{"id": 1}, {"id": 2}],
        )


if __name__ == "__main__":
    unittest.main()
