"""OSINT collector registry."""

from backend.collectors.breach import collect_breach_check
from backend.collectors.domain import collect_domain
from backend.collectors.email import collect_email
from backend.collectors.geo import collect_location
from backend.collectors.ip_intel import collect_ip_intel
from backend.collectors.username import collect_username
from backend.collectors.web_scanner import collect_web_scan
from backend.models.schemas import CollectorResult, TargetType


async def collect_domain_bundle(target: str) -> list[CollectorResult]:
    domain_result = await collect_domain(target)
    ips = domain_result.data.get("resolved_ips", [])
    ip_result = await collect_ip_intel(ips)
    return [domain_result, ip_result]


async def collect_email_bundle(target: str) -> list[CollectorResult]:
    email_result = await collect_email(target)
    breach_result = await collect_breach_check(target)
    return [email_result, breach_result]


COLLECTOR_MAP = {
    TargetType.DOMAIN: [collect_domain_bundle],
    TargetType.USERNAME: [collect_username],
    TargetType.EMAIL: [collect_email_bundle],
    TargetType.LOCATION: [collect_location],
    TargetType.WEB_SCAN: [collect_web_scan],
}


async def run_investigation_collectors(
    target: str,
    target_type: TargetType,
) -> list[CollectorResult]:
    collectors = COLLECTOR_MAP.get(target_type, [])
    results: list[CollectorResult] = []
    for collector in collectors:
        result = await collector(target)
        if isinstance(result, list):
            results.extend(result)
        else:
            results.append(result)
    return results
