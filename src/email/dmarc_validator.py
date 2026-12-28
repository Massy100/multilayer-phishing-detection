import re
from datetime import datetime, timezone
from functools import lru_cache

import dns.resolver
import dns.exception


POLICIES = {"none", "quarantine", "reject"}


def normalize_domain(value):
    """Normalize and validate a DNS domain."""

    if not isinstance(value, str):
        return None

    try:
        domain = (
            value.strip()
            .removesuffix(".")
            .encode("idna")
            .decode("ascii")
            .lower()
        )
    except UnicodeError:
        return None

    if len(domain) > 253:
        return None

    pattern = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"

    if not all(
        re.fullmatch(pattern, label)
        for label in domain.split(".")
    ):
        return None

    return domain


def dns_lookup(name):
    """Retrieve TXT records from DNS."""

    try:
        records = dns.resolver.resolve(
            name + ".",
            "TXT",
            lifetime=5
        )

        return [
            b"".join(record.strings).decode(
                "ascii", errors="replace"
            )
            for record in records
        ]

    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer
    ):
        return []


def parse_policy(records):
    """Parse a DMARC policy record."""

    matching = [
        record for record in records
        if re.fullmatch(
            r"v\s*=\s*DMARC1",
            record.split(";", 1)[0].strip()
        )
    ]

    if not matching:
        return None

    if len(matching) != 1:
        raise ValueError("Multiple DMARC records")

    tags = {}

    for item in matching[0].split(";"):

        if not item.strip():
            continue

        key, separator, value = item.partition("=")
        key = key.strip()
        value = value.strip()

        if not separator or key in tags:
            raise ValueError("Invalid DMARC record")

        tags[key] = value

    if tags.get("p") not in POLICIES:
        raise ValueError("Invalid DMARC policy")

    for tag in ("sp", "np"):
        if tag in tags and tags[tag] not in POLICIES:
            raise ValueError("Invalid subdomain policy")

    for tag in ("aspf", "adkim"):
        if tags.get(tag, "r") not in {"r", "s"}:
            raise ValueError("Invalid alignment mode")

    if tags.get("psd", "u") not in {"y", "n", "u"}:
        raise ValueError("Invalid PSD tag")

    return tags


def validate_dmarc(
    from_domain,
    spf_report=None,
    dkim_report=None,
    resolver=None
):
    """Evaluate DMARC using independently verified results."""

    lookup = resolver or dns_lookup

    spf_report = spf_report or {}
    dkim_report = dkim_report or {}

    author = normalize_domain(from_domain)

    report = {
        "checked_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "from_domain": author,
        "policy_domain": None,
        "policy": None,
        "aspf": None,
        "adkim": None,
        "spf_alignment": None,
        "dkim_alignment": None,
        "dmarc_result": "indeterminate",
        "explanation": ""
    }

    if not author:
        report["explanation"] = "Invalid From domain"
        return report

    @lru_cache(maxsize=None)
    def record_for(domain):
        return parse_policy(
            lookup("_dmarc." + domain)
        )

    def tree_walk(domain):
        """Search the DNS hierarchy, up to eight queries."""

        labels = domain.split(".")

        candidates = [domain] + [
            ".".join(labels[-size:])
            for size in range(
                min(7, len(labels) - 1),
                0,
                -1
            )
        ]

        found = []

        for candidate in candidates:

            policy = record_for(candidate)

            if policy:
                found.append((candidate, policy))

                if policy.get("psd") in {"y", "n"}:
                    break

        return found

    def organizational_domain(domain):

        records = tree_walk(domain)

        if not records:
            return domain

        policy_domain, policy = records[-1]

        if (
            policy.get("psd") == "y"
            and policy_domain != domain
        ):
            count = len(policy_domain.split(".")) + 1
            return ".".join(domain.split(".")[-count:])

        return policy_domain

    def aligned(identifier, mode):

        identifier = normalize_domain(identifier)

        if not identifier:
            return None

        if identifier == author:
            return True

        if mode == "s":
            return False

        try:
            return (
                organizational_domain(identifier)
                == organizational_domain(author)
            )

        except (
            dns.exception.DNSException,
            OSError,
            ValueError
        ):
            return None

    try:
        policy = record_for(author)
        policy_domain = author

        if not policy:

            records = tree_walk(author)

            if not records:
                report["dmarc_result"] = "none"
                report["explanation"] = (
                    "No DMARC policy found"
                )
                return report

            policy_domain, policy = records[-1]

    except (
        dns.exception.DNSException,
        OSError,
        ValueError
    ) as error:

        report["explanation"] = str(error)
        return report

    report["policy_domain"] = policy_domain

    if policy_domain == author:
        report["policy"] = policy["p"]

    elif "np" not in policy:
        report["policy"] = policy.get("sp", policy["p"])

    report["aspf"] = policy.get("aspf", "r")
    report["adkim"] = policy.get("adkim", "r")

    # Evaluate SPF alignment.

    spf_result = spf_report.get("spf_result")

    if spf_result == "pass":

        report["spf_alignment"] = aligned(
            spf_report.get("identity_domain"),
            report["aspf"]
        )

    elif spf_result in {
        "fail", "softfail", "neutral", "none"
    }:
        report["spf_alignment"] = False

    # Evaluate all independently verified DKIM domains.

    dkim_result = dkim_report.get("dkim_result")

    if dkim_result == "pass":

        domains = dkim_report.get("verified_domains", [])

        checks = [
            aligned(domain, report["adkim"])
            for domain in domains
        ]

        pending = any(
            item.get("status") == "indeterminate"
            for item in dkim_report.get("signatures", [])
        )

        if True in checks:
            report["dkim_alignment"] = True

        elif checks and None not in checks and not pending:
            report["dkim_alignment"] = False

    elif dkim_result in {"none", "not_verified"}:
        report["dkim_alignment"] = False

    # Determine the final DMARC result.

    results = [
        report["spf_alignment"],
        report["dkim_alignment"]
    ]

    if True in results:

        report["dmarc_result"] = "pass"

        report["explanation"] = (
            "At least one authenticated identifier is aligned"
        )

    elif None in results:

        report["dmarc_result"] = "indeterminate"

        report["explanation"] = (
            "Insufficient authentication evidence"
        )

    else:

        report["dmarc_result"] = "fail"

        report["explanation"] = (
            "No authenticated identifier is aligned"
        )

    return report