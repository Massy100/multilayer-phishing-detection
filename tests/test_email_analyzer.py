import hashlib
import sys
import unittest

from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "src" / "email")
)

from email_analyzer import analyze_email


class TestEmailAnalyzer(unittest.TestCase):

    def setUp(self):

        self.raw = (
            b"From: sender@example.test\r\n"
            b"To: receiver@example.test\r\n"
            b"Subject: Integration laboratory test\r\n"
            b"Received: from sender.example.test\r\n"
            b"Authentication-Results: receiver.example.test;"
            b" spf=pass; dkim=pass; dmarc=pass\r\n"
            b"\r\n"
            b"Synthetic laboratory message.\r\n"
        )

        self.digest = hashlib.sha256(
            self.raw
        ).hexdigest()

        self.evidence = {
            "sha256": self.digest,
            "smtp_ip": "192.0.2.10",
            "mail_from": "sender@example.test",
            "helo": "mail.example.test",
            "source": "Synthetic SMTP test"
        }

    def fake_dns(self, name):

        if name == "_dmarc.example.test":
            return ["v=DMARC1; p=reject"]

        return []

    def test_report_hash(self):

        report = analyze_email(
            self.raw,
            dmarc_resolver=self.fake_dns
        )

        self.assertEqual(
            report["sha256"],
            self.digest
        )

    def test_missing_smtp_evidence(self):

        report = analyze_email(
            self.raw,
            dmarc_resolver=self.fake_dns
        )

        self.assertEqual(
            report["summary"]["spf"],
            "not_performed"
        )

        self.assertEqual(
            report["summary"]["dmarc"],
            "indeterminate"
        )

        self.assertFalse(
            report["authentication_results_header_trusted"]
        )

    def test_valid_spf_evidence(self):

        checker = Mock(
            return_value=("pass", "SPF test passed")
        )

        report = analyze_email(
            self.raw,
            smtp_evidence=self.evidence,
            spf_checker=checker,
            dmarc_resolver=self.fake_dns
        )

        self.assertEqual(report["summary"]["spf"], "pass")
        self.assertEqual(report["summary"]["dmarc"], "pass")

        checker.assert_called_once()

    def test_evidence_hash_mismatch(self):

        self.evidence["sha256"] = "0" * 64

        checker = Mock()

        report = analyze_email(
            self.raw,
            smtp_evidence=self.evidence,
            spf_checker=checker,
            dmarc_resolver=self.fake_dns
        )

        self.assertEqual(
            report["summary"]["spf"],
            "not_performed"
        )

        checker.assert_not_called()

    def test_duplicate_from(self):

        raw = (
            b"From: another@example.test\r\n"
            + self.raw
        )

        report = analyze_email(
            raw,
            dmarc_resolver=self.fake_dns
        )

        self.assertIsNone(report["from_domain"])

        self.assertEqual(
            report["summary"]["dmarc"],
            "indeterminate"
        )

    def test_dkim_pass_integration(self):

        dkim_report = {
            "sha256": self.digest,
            "dkim_result": "pass",
            "verified_domains": ["example.test"],
            "signatures": []
        }

        with patch(
            "email_analyzer.validate_dkim",
            return_value=dkim_report
        ):

            report = analyze_email(
                self.raw,
                dmarc_resolver=self.fake_dns
            )

        self.assertEqual(
            report["summary"]["dkim"],
            "pass"
        )

        self.assertEqual(
            report["summary"]["dmarc"],
            "pass"
        )

    def test_dkim_report_hash_mismatch(self):

        dkim_report = {
            "sha256": "invalid",
            "dkim_result": "pass",
            "verified_domains": ["example.test"]
        }

        with patch(
            "email_analyzer.validate_dkim",
            return_value=dkim_report
        ):

            with self.assertRaises(ValueError):

                analyze_email(
                    self.raw,
                    dmarc_resolver=self.fake_dns
                )


if __name__ == "__main__":
    unittest.main()