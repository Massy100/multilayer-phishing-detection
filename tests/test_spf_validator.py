
import unittest

from unittest.mock import Mock

from src.email.spf_validator import validate_spf


class TestSPFValidator(unittest.TestCase):

    def test_spf_pass(self):
        checker = Mock(
            return_value=("pass", "Authorized IP")
        )

        report = validate_spf(
            "192.0.2.10",
            "sender@example.test",
            "mail.example.test",
            checker=checker,
        )

        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["spf_result"], "pass")

        checker.assert_called_once_with(
            i="192.0.2.10",
            s="sender@example.test",
            h="mail.example.test",
            querytime=20,
        )

    def test_spf_fail(self):
        checker = Mock(
            return_value=("fail", "Unauthorized IP")
        )

        report = validate_spf(
            "192.0.2.10",
            "sender@example.test",
            "mail.example.test",
            checker=checker,
        )

        self.assertEqual(report["status"], "fail")

    def test_spf_indeterminate(self):
        for result in [
            "softfail",
            "neutral",
            "none",
            "temperror",
            "permerror",
        ]:
            with self.subTest(result=result):
                checker = Mock(
                    return_value=(result, "Test result")
                )

                report = validate_spf(
                    "192.0.2.10",
                    "sender@example.test",
                    "mail.example.test",
                    checker=checker,
                )

                self.assertEqual(
                    report["status"],
                    "indeterminate",
                )

                self.assertEqual(
                    report["spf_result"],
                    result,
                )

    def test_missing_evidence(self):
        checker = Mock()

        report = validate_spf(
            None,
            "sender@example.test",
            "mail.example.test",
            checker=checker,
        )

        self.assertEqual(
            report["status"],
            "indeterminate",
        )

        checker.assert_not_called()

    def test_invalid_ip(self):
        checker = Mock()

        report = validate_spf(
            "invalid-ip",
            "sender@example.test",
            "mail.example.test",
            checker=checker,
        )

        self.assertEqual(
            report["status"],
            "indeterminate",
        )

        checker.assert_not_called()

    def test_null_reverse_path(self):
        checker = Mock(
            return_value=("pass", "Authorized IP")
        )

        report = validate_spf(
            "192.0.2.10",
            "<>",
            "mail.example.test",
            checker=checker,
        )

        self.assertEqual(
            report["identity_domain"],
            "mail.example.test",
        )

        checker.assert_called_once_with(
            i="192.0.2.10",
            s="postmaster@mail.example.test",
            h="mail.example.test",
            querytime=20,
        )

    def test_dns_error(self):
        checker = Mock(
            side_effect=TimeoutError("DNS timeout")
        )

        report = validate_spf(
            "192.0.2.10",
            "sender@example.test",
            "mail.example.test",
            checker=checker,
        )

        self.assertEqual(
            report["status"],
            "indeterminate",
        )

        self.assertEqual(
            report["spf_result"],
            "temperror",
        )


if __name__ == "__main__":
    unittest.main()
