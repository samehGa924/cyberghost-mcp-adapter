import os
import sys
import unittest

sys.path.insert(0, "src")

from adapter import validate_record, parse_history_items, sanitize_in_scope_record


class AdapterValidationTests(unittest.TestCase):

    def valid_record(self):
        return {
            "request": "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "response": "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
            "notes": "",
        }

    def test_accept_complete_record(self):
        request, response = validate_record(self.valid_record())
        self.assertIn("GET /", request)
        self.assertIn("200 OK", response)

    def test_reject_non_dictionary(self):
        with self.assertRaises(ValueError):
            validate_record([])

    def test_reject_missing_request(self):
        record = self.valid_record()
        record["request"] = "<no request>"
        with self.assertRaises(ValueError):
            validate_record(record)

    def test_reject_missing_response(self):
        record = self.valid_record()
        record["response"] = "<no response>"
        with self.assertRaises(ValueError):
            validate_record(record)

    def test_reject_truncated_request(self):
        record = self.valid_record()
        record["request"] += "... (truncated)"
        with self.assertRaises(ValueError):
            validate_record(record)

    def test_reject_truncated_response(self):
        record = self.valid_record()
        record["response"] += "... (truncated)"
        with self.assertRaises(ValueError):
            validate_record(record)

    def test_reject_truncated_notes(self):
        record = self.valid_record()
        record["notes"] = "... (truncated)"
        with self.assertRaises(ValueError):
            validate_record(record)

    def test_reject_non_string_response(self):
        record = self.valid_record()
        record["response"] = None
        with self.assertRaises(ValueError):
            validate_record(record)


    def test_parse_single_json_record(self):
        raw = '{"request": "GET / HTTP/1.1", "response": "HTTP/1.1 200 OK"}'
        self.assertEqual(len(parse_history_items(raw)), 1)

    def test_parse_multiple_json_records(self):
        first = '{"request": "GET /a", "response": "HTTP/1.1 200 OK"}'
        second = '{"request": "GET /b", "response": "HTTP/1.1 404 Not Found"}'
        records = parse_history_items(first + "\n\n" + second)
        self.assertEqual(len(records), 2)
        self.assertEqual(records[1]["request"], "GET /b")

    def test_parse_empty_history(self):
        self.assertEqual(parse_history_items("Reached end of items"), [])

    def test_reject_invalid_json_history(self):
        with self.assertRaises(ValueError):
            parse_history_items("not valid json")

    def test_reject_non_object_history_item(self):
        with self.assertRaises(ValueError):
            parse_history_items('["not", "an", "object"]')


    def test_accept_in_scope_cyberghost_host(self):
        record = self.valid_record()
        record["request"] = "GET / HTTP/1.1\r\nHost: www.cyberghostvpn.com\r\n\r\n"
        result = sanitize_in_scope_record(record, "test")
        self.assertIsNotNone(result)
        self.assertEqual(result["sanitized"]["host_classification"], "in_scope")

    def test_reject_third_party_host(self):
        record = self.valid_record()
        result = sanitize_in_scope_record(record, "test")
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "out_of_scope")

    def test_reject_uncertain_dns_leak_host(self):
        record = self.valid_record()
        record["request"] = "GET /i HTTP/1.1\r\nHost: test.dns-leak.cyberghost.app\r\n\r\n"
        result = sanitize_in_scope_record(record, "test")
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "unknown_scope")


if __name__ == "__main__":
    unittest.main()
