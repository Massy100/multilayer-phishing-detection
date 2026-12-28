import argparse
import hashlib
import json

from pathlib import Path
from datetime import datetime, timezone
from email import policy
from email.parser import BytesHeaderParser

from header_analyzer import analyze_headers
from spf_validator import validate_spf
from dkim_validator import validate_dkim
from dmarc_validator import validate_dmarc, normalize_domain


def extract_from_domain(raw):
    """Extract a single valid From domain."""

    message = BytesHeaderParser(
        policy=policy.default
    ).parsebytes(raw)

    headers = message.get_all("From", [])

    if len(headers) != 1:
        return None

    header = headers[0]

    if header.defects:
        return None

    if any(
        group.display_name is not None
        for group in header.groups
    ):
        return None

    if len(header.addresses) != 1:
        return None

    return normalize_domain(
        header.addresses[0].domain
    )


def validate_smtp_evidence(evidence, sha256):
    """Check external SMTP evidence and message binding."""

    if evidence is None:
        return False, "SMTP evidence not supplied"

    if not isinstance(evidence, dict):
        return False, "Invalid evidence format"

    if evidence.get("sha256") != sha256:
        return False, "Evidence SHA-256 mismatch"

    required = [
        "smtp_ip",
        "mail_from",
        "helo",
        "source"
    ]

    for field in required:

        value = evidence.get(field)

        if not isinstance(value, str) or not value.strip():
            return False, f"Missing evidence field: {field}"

    return True, "Evidence supplied and hash matched"


def analyze_email(
    raw,
    smtp_evidence=None,
    spf_checker=None,
    dkim_dnsfunc=None,
    dmarc_resolver=None
):
    """Run all technical email analysis modules."""

    digest = hashlib.sha256(raw).hexdigest()

    from_domain = extract_from_domain(raw)

    # Step 1: Header analysis.

    header_report = analyze_headers(raw)

    if header_report.get("sha256") != digest:
        raise ValueError("Header report SHA-256 mismatch")

    header_report.pop(
        "authentication_validation",
        None
    )

    # Step 2: Validate external SMTP evidence.

    evidence_valid, evidence_message = (
        validate_smtp_evidence(
            smtp_evidence,
            digest
        )
    )

    # Step 3: SPF verification.

    if evidence_valid:

        spf_report = validate_spf(
            smtp_ip=smtp_evidence["smtp_ip"],
            mail_from=smtp_evidence["mail_from"],
            helo=smtp_evidence["helo"],
            checker=spf_checker
        )

    else:

        spf_report = {
            "spf_result": "not_performed",
            "identity_domain": None,
            "status": "not_performed",
            "explanation": evidence_message
        }

    # Step 4: DKIM verification.

    dkim_report = validate_dkim(
        raw,
        dnsfunc=dkim_dnsfunc
    )

    if dkim_report.get("sha256") != digest:
        raise ValueError("DKIM report SHA-256 mismatch")

    # Step 5: DMARC verification.

    dmarc_report = validate_dmarc(
        from_domain,
        spf_report,
        dkim_report,
        resolver=dmarc_resolver
    )

    # Step 6: Unified report.

    return {
        "report_version": "1.0",
        "sha256": digest,
        "analyzed_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "from_domain": from_domain,
        "header_analysis": header_report,
        "smtp_evidence": {
            "hash_matched_and_complete": evidence_valid,
            "explanation": evidence_message,
            "source": (
                smtp_evidence.get("source")
                if evidence_valid
                else None
            )
        },
        "authentication": {
            "spf": spf_report,
            "dkim": dkim_report,
            "dmarc": dmarc_report
        },
        "summary": {
            "spf": spf_report.get("spf_result"),
            "dkim": dkim_report.get("dkim_result"),
            "dmarc": dmarc_report.get("dmarc_result")
        },
        "authentication_results_header_trusted": False
    }


def main():

    parser = argparse.ArgumentParser(
        description="Multilayer email technical analyzer"
    )

    parser.add_argument("email_file")

    parser.add_argument(
        "--smtp-evidence",
        help="JSON file with external SMTP evidence"
    )

    parser.add_argument(
        "--output",
        help="Output JSON report"
    )

    args = parser.parse_args()

    raw = Path(args.email_file).read_bytes()

    smtp_evidence = None

    if args.smtp_evidence:

        smtp_evidence = json.loads(
            Path(args.smtp_evidence).read_text(
                encoding="utf-8-sig"
            )
        )

    report = analyze_email(
        raw,
        smtp_evidence=smtp_evidence
    )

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