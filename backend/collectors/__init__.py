"""OSINT collector registry."""

from backend.collectors.deep_bundle import collect_domain_bundle, collect_email_bundle
from backend.collectors.geo import collect_location
from backend.collectors.username import collect_username
from backend.collectors.web_scanner import collect_web_scan
from backend.models.schemas import CollectorResult, TargetType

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
