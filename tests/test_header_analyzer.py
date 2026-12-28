
import hashlib
import unittest

from src.email.header_analyzer import analyze_headers


class TestHeaderAnalyzer(unittest.TestCase):

    def test_extract_headers(self):
        raw = (
            b"From: sender@example.test\r\n"
            b"Subject: Test message\r\n"
            b"Received: from sender.example.test\r\n"
            b"\r\n"
            b"Test body"
        )

        report = analyze_headers(raw)

        self.assertEqual(
            report["headers"]["from"],
            ["sender@example.test"],
        )

        self.assertEqual(
            report["headers"]["subject"],
            ["Test message"],
        )

    def test_missing_from(self):
        raw = b"Subject: Test\r\n\r\nBody"

        report = analyze_headers(raw)

        self.assertIn(
            "missing_from",
            report["issues"],
        )

    def test_duplicate_from(self):
        raw = (
            b"From: first@example.test\r\n"
            b"From: second@example.test\r\n"
            b"\r\nBody"
        )

        report = analyze_headers(raw)

        self.assertIn(
            "duplicate_from",
            report["issues"],
        )

    def test_sha256(self):
        raw = b"Subject: Test\r\n\r\nBody"

        report = analyze_headers(raw)

        self.assertEqual(
            report["sha256"],
            hashlib.sha256(raw).hexdigest(),
        )

    def test_authentication_not_verified(self):
        raw = (
            b"Authentication-Results: "
            b"receiver.example.test; spf=pass\r\n"
            b"\r\nBody"
        )

        report = analyze_headers(raw)

        self.assertEqual(
            report["authentication_validation"]["spf"],
            "not_performed",
        )


if __name__ == "__main__":
    unittest.main()
