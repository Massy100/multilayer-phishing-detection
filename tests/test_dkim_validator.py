import base64
import sys
import unittest
from pathlib import Path

import dkim
import dns.exception

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "src" / "email")
)

from dkim_validator import validate_dkim


class TestDKIMValidator(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )

        private_pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()
        )

        public_der = key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo
        )

        cls.dns_record = (
            b"v=DKIM1; k=rsa; p="
            + base64.b64encode(public_der)
        )

        cls.message = (
            b"From: sender@example.test\r\n"
            b"To: receiver@example.test\r\n"
            b"Subject: DKIM laboratory test\r\n"
            b"\r\n"
            b"Original body\r\n"
        )

        signature = dkim.sign(
            cls.message,
            selector=b"test",
            domain=b"example.test",
            privkey=private_pem,
            include_headers=[b"from", b"to", b"subject"]
        )

        cls.signed_message = signature + cls.message

    def fake_dns(self, name, timeout=5):
        if name.rstrip(b".") == b"test._domainkey.example.test":
            return self.dns_record
        return None

    def test_valid_signature(self):
        report = validate_dkim(
            self.signed_message,
            dnsfunc=self.fake_dns
        )
        self.assertEqual(report["dkim_result"], "pass")
        self.assertEqual(
            report["verified_domains"],
            ["example.test"]
        )

    def test_modified_message(self):
        modified = self.signed_message.replace(
            b"Original body",
            b"Modified body"
        )
        report = validate_dkim(
            modified,
            dnsfunc=self.fake_dns
        )
        self.assertEqual(
            report["dkim_result"],
            "not_verified"
        )

    def test_missing_signature(self):
        report = validate_dkim(self.message)
        self.assertEqual(report["dkim_result"], "none")
        self.assertEqual(report["signature_count"], 0)

    def test_missing_public_key(self):
        report = validate_dkim(
            self.signed_message,
            dnsfunc=lambda name, timeout=5: None
        )
        self.assertEqual(
            report["dkim_result"],
            "not_verified"
        )

    def test_dns_timeout(self):
        def broken_dns(name, timeout=5):
            raise dns.exception.Timeout()

        report = validate_dkim(
            self.signed_message,
            dnsfunc=broken_dns
        )
        self.assertEqual(
            report["dkim_result"],
            "indeterminate"
        )


if __name__ == "__main__":
    unittest.main()