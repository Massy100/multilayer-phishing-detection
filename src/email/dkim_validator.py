import argparse
import hashlib
import json
from pathlib import Path
from datetime import datetime, timezone
from email import policy
from email.parser import BytesHeaderParser

import dkim
import dns.resolver
import dns.exception


def dns_lookup(name, timeout=5):
    """Retrieve a DKIM public key from DNS."""

    try:
        records = dns.resolver.resolve(
            name.decode("ascii"),
            "TXT",
            lifetime=timeout
        )

        keys = [
            b"".join(record.strings)
            for record in records
        ]

        if len(keys) != 1:
            raise dns.exception.DNSException(
                "Ambiguous DNS TXT records"
            )

        return keys[0]

    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer
    ):
        return None


def extract_tags(signature):
    """Extract metadata from a DKIM signature."""

    tags = {}

    for item in str(signature).split(";"):
        key, separator, value = item.partition("=")

        if separator:
            tags[key.strip()] = value.strip()

    return tags


def validate_dkim(raw, dnsfunc=None):
    """Verify all DKIM signatures in an email."""

    lookup = dnsfunc or dns_lookup

    message = BytesHeaderParser(
        policy=policy.compat32
    ).parsebytes(raw)

    signatures = message.get_all(
        "DKIM-Signature", []
    )

    report = {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "checked_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "signature_count": len(signatures),
        "dkim_result": "none",
        "verified_domains": [],
        "signatures": []
    }

    for index, signature in enumerate(signatures):

        tags = extract_tags(signature)

        result = {
            "index": index,
            "domain": tags.get("d"),
            "selector": tags.get("s"),
            "algorithm": tags.get("a"),
            "body_length_limit": tags.get("l"),
            "status": "not_verified",
            "explanation": ""
        }

        try:
            verifier = dkim.DKIM(raw)

            verified = verifier.verify(
                idx=index,
                dnsfunc=lookup
            )

            if verified:
                result["status"] = "pass"
                result["explanation"] = (
                    "DKIM signature verified successfully"
                )

                if result["domain"]:
                    report["verified_domains"].append(
                        result["domain"].lower()
                    )

            else:
                result["explanation"] = (
                    "Signature could not be verified"
                )

        except (dns.exception.DNSException, OSError) as error:
            result["status"] = "indeterminate"
            result["explanation"] = (
                f"DNS verification unavailable: {error}"
            )

        except (dkim.DKIMException, ValueError) as error:
            result["explanation"] = (
                f"Invalid or unverifiable signature: {error}"
            )

        report["signatures"].append(result)

    report["verified_domains"] = sorted(
        set(report["verified_domains"])
    )

    if report["verified_domains"]:
        report["dkim_result"] = "pass"

    elif any(
        item["status"] == "indeterminate"
        for item in report["signatures"]
    ):
        report["dkim_result"] = "indeterminate"

    elif signatures:
        report["dkim_result"] = "not_verified"

    return report


def main():

    parser = argparse.ArgumentParser(
        description="DKIM signature validator"
    )

    parser.add_argument("email_file")
    parser.add_argument("--output")

    args = parser.parse_args()

    raw = Path(args.email_file).read_bytes()

    report = validate_dkim(raw)

    output = json.dumps(
        report,
        indent=4,
        ensure_ascii=False
    )

    if args.output:
        Path(args.output).write_text(
            output,
            encoding="utf-8"
        )

        print(f"Report saved to: {args.output}")

    else:
        print(output)


if __name__ == "__main__":
    main()