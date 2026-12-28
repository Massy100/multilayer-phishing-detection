import sys
import unittest
from pathlib import Path

import dns.exception

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "src" / "email")
)

from dmarc_validator import validate_dmarc


class TestDMARCValidator(unittest.TestCase):

    def setUp(self):

        self.records = {
            "_dmarc.example.test": [
                "v=DMARC1; p=reject; sp=quarantine"
            ]
        }

        self.spf_pass = {
            "spf_result": "pass",
            "identity_domain": "example.test"
        }

        self.spf_fail = {
            "spf_result": "fail"
        }

        self.dkim_pass = {
            "dkim_result": "pass",
            "verified_domains": ["example.test"]
        }

        self.dkim_none = {
            "dkim_result": "none",
            "verified_domains": []
        }

    def fake_dns(self, name):
        return self.records.get(name, [])

    def test_spf_alignment(self):

        report = validate_dmarc(
            "example.test",
            self.spf_pass,
            self.dkim_none,
            self.fake_dns
        )

        self.assertEqual(report["dmarc_result"], "pass")
        self.assertTrue(report["spf_alignment"])

    def test_dkim_alignment(self):

        report = validate_dmarc(
            "example.test",
            self.spf_fail,
            self.dkim_pass,
            self.fake_dns
        )

        self.assertEqual(report["dmarc_result"], "pass")
        self.assertTrue(report["dkim_alignment"])

    def test_authentication_failure(self):

        report = validate_dmarc(
            "example.test",
            self.spf_fail,
            self.dkim_none,
            self.fake_dns
        )

        self.assertEqual(report["dmarc_result"], "fail")

    def test_strict_alignment(self):

        self.records["_dmarc.example.test"] = [
            "v=DMARC1; p=reject; aspf=s; adkim=s"
        ]

        spf = {
            "spf_result": "pass",
            "identity_domain": "mail.example.test"
        }

        report = validate_dmarc(
            "example.test",
            spf,
            self.dkim_none,
            self.fake_dns
        )

        self.assertEqual(report["dmarc_result"], "fail")

    def test_relaxed_alignment(self):

        spf = {
            "spf_result": "pass",
            "identity_domain": "bounce.example.test"
        }

        report = validate_dmarc(
            "mail.example.test",
            spf,
            self.dkim_none,
            self.fake_dns
        )

        self.assertEqual(report["dmarc_result"], "pass")
        self.assertEqual(report["policy"], "quarantine")

    def test_unaligned_domain(self):

        spf = {
            "spf_result": "pass",
            "identity_domain": "other.test"
        }

        report = validate_dmarc(
            "example.test",
            spf,
            self.dkim_none,
            self.fake_dns
        )

        self.assertEqual(report["dmarc_result"], "fail")

    def test_missing_policy(self):

        report = validate_dmarc(
            "unknown.test",
            self.spf_pass,
            self.dkim_none,
            self.fake_dns
        )

        self.assertEqual(report["dmarc_result"], "none")

    def test_missing_evidence(self):

        report = validate_dmarc(
            "example.test",
            resolver=self.fake_dns
        )

        self.assertEqual(
            report["dmarc_result"],
            "indeterminate"
        )

    def test_dns_timeout(self):

        def broken_dns(name):
            raise dns.exception.Timeout()

        report = validate_dmarc(
            "example.test",
            self.spf_pass,
            self.dkim_none,
            broken_dns
        )

        self.assertEqual(
            report["dmarc_result"],
            "indeterminate"
        )

    def test_multiple_policies(self):

        self.records["_dmarc.example.test"] = [
            "v=DMARC1; p=reject",
            "v=DMARC1; p=none"
        ]

        report = validate_dmarc(
            "example.test",
            self.spf_pass,
            self.dkim_none,
            self.fake_dns
        )

        self.assertEqual(
            report["dmarc_result"],
            "indeterminate"
        )

    def test_multiple_dkim_domains(self):

        dkim = {
            "dkim_result": "pass",
            "verified_domains": [
                "other.test",
                "example.test"
            ]
        }

        report = validate_dmarc(
            "example.test",
            self.spf_fail,
            dkim,
            self.fake_dns
        )

        self.assertEqual(report["dmarc_result"], "pass")


if __name__ == "__main__":
    unittest.main()