"""Deep OSINT bundles — multi-phase scans for non-web target types."""

from __future__ import annotations

import re
import time

from backend.collectors.base import client
from backend.collectors.breach import collect_breach_check
from backend.collectors.domain import collect_domain
from backend.collectors.email import collect_email
from backend.collectors.ip_intel import collect_ip_intel
from backend.collectors.web_scanner import (
    _normalize_domain,
    _select_scan_hosts,
    collect_api_endpoints,
    collect_credential_scan,
    collect_subdomains,
)
from backend.config import settings
from backend.models.schemas import CollectorResult


def _ipv4_from_subdomains(subdomain_result: CollectorResult) -> list[str]:
    ips: list[str] = []
    for entry in subdomain_result.data.get("subdomains", []):
        record = entry.get("record", "")
        if record and re.match(r"^\d{1,3}(\.\d{1,3}){3}$", record):
            ips.append(record)
    return ips


async def collect_domain_bundle(target: str) -> list[CollectorResult]:
    """Deep domain scan: DNS/WHOIS/SSL, subdomains, APIs, credentials, IP intel."""
    domain = _normalize_domain(target)
    started = time.perf_counter()

    domain_result = await collect_domain(domain)
    async with client() as http_client:
        subdomain_result = await collect_subdomains(domain, http_client)
        scan_hosts = _select_scan_hosts(domain, subdomain_result.data)
        api_result = await collect_api_endpoints(domain, http_client, scan_hosts)
        cred_result = await collect_credential_scan(domain, http_client, scan_hosts)

    resolved = domain_result.data.get("resolved_ips", [])
    extra_ips = _ipv4_from_subdomains(subdomain_result)
    all_ips = list(dict.fromkeys(resolved + extra_ips))
    ip_result = await collect_ip_intel(all_ips)

    duration = round(time.perf_counter() - started, 2)
    for result in (domain_result, subdomain_result, api_result, cred_result, ip_result):
        result.data["duration_seconds"] = duration
        result.data["phase"] = result.collector

    return [domain_result, subdomain_result, api_result, cred_result, ip_result]


async def collect_email_bundle(target: str) -> list[CollectorResult]:
    """Deep email scan: validation, breach check, and full domain exposure scan."""
    started = time.perf_counter()
    email_result = await collect_email(target)
    breach_result = await collect_breach_check(target)

    if email_result.status != "success":
        duration = round(time.perf_counter() - started, 2)
        email_result.data["duration_seconds"] = duration
        return [email_result, breach_result]

    domain = email_result.data.get("domain", "")
    if not domain:
        duration = round(time.perf_counter() - started, 2)
        email_result.data["duration_seconds"] = duration
        return [email_result, breach_result]

    async with client() as http_client:
        subdomain_result = await collect_subdomains(domain, http_client)
        scan_hosts = _select_scan_hosts(domain, subdomain_result.data)
        api_result = await collect_api_endpoints(domain, http_client, scan_hosts)
        cred_result = await collect_credential_scan(
            domain,
            http_client,
            scan_hosts[: settings.scan_cred_hosts],
        )

    duration = round(time.perf_counter() - started, 2)
    for result in (email_result, breach_result, subdomain_result, api_result, cred_result):
        if result.data is not None:
            result.data["duration_seconds"] = duration

    return [email_result, breach_result, subdomain_result, api_result, cred_result]
