
import argparse
import hashlib
import json

from pathlib import Path
from email import policy
from email.parser import BytesHeaderParser


HEADER_FIELDS = {
    "from": "From",
    "to": "To",
    "reply_to": "Reply-To",
    "return_path": "Return-Path",
    "subject": "Subject",
    "date": "Date",
    "message_id": "Message-ID",
    "received": "Received",
    "received_spf": "Received-SPF",
    "dkim_signature": "DKIM-Signature",
    "authentication_results": "Authentication-Results",
}


def analyze_headers(raw: bytes) -> dict:
    """Extract email headers without validating authentication."""

    message = BytesHeaderParser(
        policy=policy.default
    ).parsebytes(raw)

    headers = {}

    for key, header_name in HEADER_FIELDS.items():
        headers[key] = [
            str(value)
            for value in message.get_all(header_name, [])
        ]

    issues = []

    if not headers["from"]:
        issues.append("missing_from")

    if len(headers["from"]) > 1:
        issues.append("duplicate_from")

    if not headers["received"]:
        issues.append("missing_received")

    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "headers": headers,
        "issues": issues,
        "parser_defects": [
            type(defect).__name__
            for defect in message.defects
        ],
        "authentication_validation": {
            "spf": "not_performed",
            "dkim": "not_performed",
            "dmarc": "not_performed",
        },
    }


def analyze_file(file_path: Path) -> dict:
    """Read an EML file and analyze its headers."""

    raw = file_path.read_bytes()
    return analyze_headers(raw)


def main():
    parser = argparse.ArgumentParser(
        description="Email header analysis tool"
    )

    parser.add_argument(
        "file",
        type=Path,
        help="Path to the EML file",
    )

    parser.add_argument(
        "--output",
        type=Path,
        help="Optional JSON output path",
    )

    args = parser.parse_args()

    try:
        report = analyze_file(args.file)

        result = json.dumps(
            report,
            indent=4,
            ensure_ascii=False,
        )

        if args.output:
            args.output.parent.mkdir(
                parents=True,
                exist_ok=True,
            )

            args.output.write_text(
                result,
                encoding="utf-8",
            )

            print(f"Report saved to: {args.output}")

        else:
            print(result)

    except OSError as error:
        parser.exit(1, f"Error: {error}\n")


if __name__ == "__main__":
    main()
