
import argparse
import ipaddress
import json

from datetime import datetime, timezone


def validate_spf(smtp_ip, mail_from, helo, checker=None):
    """Validate SPF using trusted SMTP session metadata."""

    report = {
        "smtp_ip": smtp_ip,
        "mail_from": mail_from,
        "helo": helo,
        "identity_domain": None,
        "spf_result": "not_performed",
        "status": "indeterminate",
        "explanation": None,
        "checked_at_utc": None,
    }

    # A missing value differs from a null SMTP reverse-path.
    if not smtp_ip or mail_from is None or not helo:
        report["explanation"] = "Missing SMTP evidence"
        return report

    try:
        normalized_ip = str(ipaddress.ip_address(smtp_ip))
    except ValueError:
        report["explanation"] = "Invalid SMTP IP address"
        return report

    sender = mail_from.strip()

    if sender == "<>":
        sender = ""

    # RFC 7208: use postmaster@HELO for a null reverse-path.
    if not sender:
        sender = f"postmaster@{helo}"

    if "@" not in sender:
        report["explanation"] = "Invalid envelope sender"
        return report

    local_part, domain = sender.rsplit("@", 1)

    if not local_part or not domain:
        report["explanation"] = "Invalid sender identity"
        return report

    report["identity_domain"] = domain.lower()

    if checker is None:
        try:
            import spf
            checker = spf.check2
        except ImportError:
            report["explanation"] = "PySPF dependency unavailable"
            return report

    report["checked_at_utc"] = datetime.now(
        timezone.utc
    ).isoformat()

    try:
        result, explanation = checker(
            i=normalized_ip,
            s=sender,
            h=helo,
            querytime=20,
        )

        result = result.lower()

        report["spf_result"] = result
        report["explanation"] = explanation

        if result == "pass":
            report["status"] = "pass"

        elif result == "fail":
            report["status"] = "fail"

        else:
            report["status"] = "indeterminate"

    except (OSError, TimeoutError) as error:
        report["spf_result"] = "temperror"
        report["explanation"] = str(error)

    return report


def main():
    parser = argparse.ArgumentParser(
        description="SPF validation tool"
    )

    parser.add_argument("--ip")
    parser.add_argument("--mail-from")
    parser.add_argument("--helo")

    args = parser.parse_args()

    report = validate_spf(
        smtp_ip=args.ip,
        mail_from=args.mail_from,
        helo=args.helo,
    )

    print(json.dumps(
        report,
        indent=4,
        ensure_ascii=False,
    ))


if __name__ == "__main__":
    main()
