"""Domain OSINT collector — DNS, WHOIS, SSL."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

import dns.resolver
import whois

from backend.models.schemas import CollectorResult


def _resolve_records(domain: str, rtype: str) -> list[str]:
    try:
        answers = dns.resolver.resolve(domain, rtype)
        return [str(r) for r in answers]
    except Exception:
        return []


def _ssl_grade(not_after: str | None, valid: bool) -> str:
    if not valid or not not_after:
        return "F"
    try:
        expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days_left = (expires - datetime.now(timezone.utc)).days
        if days_left < 0:
            return "F"
        if days_left < 30:
            return "C"
        if days_left < 90:
            return "B"
        return "A"
    except Exception:
        return "B" if valid else "F"


def _ssl_info(domain: str) -> dict:
    try:
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as secure:
                cert = secure.getpeercert()
                not_after = cert.get("notAfter")
                issuer = dict(x[0] for x in cert.get("issuer", []))
                subject = dict(x[0] for x in cert.get("subject", []))
                tls_version = secure.version()
                valid = True
                grade = _ssl_grade(not_after, valid)
                return {
                    "valid": True,
                    "grade": grade,
                    "tls_version": tls_version,
                    "issuer": issuer.get("organizationName", "Unknown"),
                    "subject_cn": subject.get("commonName", domain),
                    "expires": not_after,
                    "san": [entry[1] for entry in cert.get("subjectAltName", []) if entry[0] == "DNS"],
                }
    except Exception as exc:
        return {"valid": False, "grade": "F", "error": str(exc)}


def _whois_lookup(domain: str) -> dict:
    try:
        record = whois.whois(domain)
        return {
            "registrar": record.registrar,
            "creation_date": _format_date(record.creation_date),
            "expiration_date": _format_date(record.expiration_date),
            "updated_date": _format_date(record.updated_date),
            "name_servers": _normalize_list(record.name_servers),
            "status": _normalize_list(record.status),
            "emails": _normalize_list(record.emails),
            "org": record.org,
            "country": record.country,
        }
    except Exception as exc:
        return {"error": str(exc)}


def _format_date(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, list):
        value = value[0]
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _normalize_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return [str(v) for v in value]


async def collect_domain(domain: str) -> CollectorResult:
    domain = domain.lower().strip().removeprefix("http://").removeprefix("https://").split("/")[0]

    dns_records = {
        "A": _resolve_records(domain, "A"),
        "AAAA": _resolve_records(domain, "AAAA"),
        "MX": _resolve_records(domain, "MX"),
        "NS": _resolve_records(domain, "NS"),
        "TXT": _resolve_records(domain, "TXT"),
        "CNAME": _resolve_records(domain, "CNAME"),
    }

    data = {
        "domain": domain,
        "dns": dns_records,
        "whois": _whois_lookup(domain),
        "ssl": _ssl_info(domain),
        "resolved_ips": dns_records["A"] + dns_records["AAAA"],
        "has_mx": len(dns_records["MX"]) > 0,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    return CollectorResult(
        collector="domain_intel",
        status="success",
        data=data,
    )
