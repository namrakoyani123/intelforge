"""Email OSINT collector — format, domain, and MX analysis."""

from __future__ import annotations

import re

import dns.resolver

from backend.collectors.domain import collect_domain
from backend.models.schemas import CollectorResult

EMAIL_PATTERN = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")


def _email_parts(email: str) -> tuple[str, str] | None:
    email = email.strip().lower()
    if not EMAIL_PATTERN.match(email):
        return None
    local, domain = email.split("@", 1)
    return local, domain


def _mx_records(domain: str) -> list[str]:
    try:
        answers = dns.resolver.resolve(domain, "MX")
        return sorted(str(r) for r in answers)
    except Exception:
        return []


def _disposable_check(domain: str) -> bool:
    disposable_domains = {
        "mailinator.com",
        "guerrillamail.com",
        "tempmail.com",
        "10minutemail.com",
        "yopmail.com",
        "throwaway.email",
    }
    return domain in disposable_domains


def _email_security_records(domain: str) -> dict:
    txt_records = _txt_records(domain)
    spf = [record for record in txt_records if record.lower().startswith("v=spf1")]
    dmarc = [record for record in txt_records if record.lower().startswith("v=dmarc1")]
    return {
        "spf_records": spf,
        "dmarc_records": dmarc,
        "has_spf": bool(spf),
        "has_dmarc": bool(dmarc),
    }


def _txt_records(domain: str) -> list[str]:
    try:
        answers = dns.resolver.resolve(domain, "TXT")
        return ["".join(part.decode() if isinstance(part, bytes) else str(part) for part in answer.strings) for answer in answers]
    except Exception:
        return []


async def collect_email(email: str) -> CollectorResult:
    parts = _email_parts(email)
    if not parts:
        return CollectorResult(
            collector="email_intel",
            status="error",
            error="Invalid email format",
        )

    local_part, domain = parts
    mx = _mx_records(domain)
    security = _email_security_records(domain)
    domain_intel = await collect_domain(domain)

    return CollectorResult(
        collector="email_intel",
        status="success",
        data={
            "email": email.strip().lower(),
            "local_part": local_part,
            "domain": domain,
            "format_valid": True,
            "mx_records": mx,
            "has_mx": len(mx) > 0,
            "is_disposable": _disposable_check(domain),
            "email_security": security,
            "domain_intel": domain_intel.data,
        },
    )
