"""Risk summary builder from collector results."""

from __future__ import annotations

from backend.models.schemas import CollectorResult


def build_risk_summary(results: list[CollectorResult]) -> dict:
    summary: dict = {
        "level": "Low",
        "signals": [],
        "stats": {},
    }
    score = 0

    for result in results:
        if result.status != "success":
            continue
        data = result.data

        if result.collector == "subdomain_enum":
            live = data.get("live_count", 0)
            total = data.get("total_found", 0)
            summary["stats"]["subdomains"] = total
            summary["stats"]["live_hosts"] = live
            if live > 15:
                score += 2
                summary["signals"].append(f"{live} live subdomains exposed")

        elif result.collector == "api_discovery":
            endpoints = data.get("endpoints_found", 0)
            protected = data.get("protected_count", 0)
            hosts = data.get("hosts_scanned_count", 1)
            summary["stats"]["api_endpoints"] = endpoints
            summary["stats"]["api_hosts_scanned"] = hosts
            summary["stats"]["protected_endpoints"] = protected
            if endpoints > 30:
                score += 1
                summary["signals"].append(f"{endpoints} API endpoints discovered across {hosts} hosts")

        elif result.collector == "credential_scan":
            creds = data.get("findings_count", 0)
            summary["stats"]["credential_findings"] = creds
            if creds > 0:
                score += 4
                summary["signals"].append(f"{creds} potential hardcoded credential pattern(s)")

        elif result.collector == "domain_intel":
            grade = data.get("ssl", {}).get("grade", "A")
            summary["stats"]["ssl_grade"] = grade
            if grade in ("F", "C"):
                score += 2
                summary["signals"].append(f"SSL grade {grade}")

        elif result.collector == "breach_check":
            if data.get("checked") and data.get("breach_count", 0) > 0:
                score += 3
                summary["signals"].append(f"Email found in {data['breach_count']} breach(es)")
            summary["stats"]["breach_count"] = data.get("breach_count", 0)

        elif result.collector == "ip_intel":
            summary["stats"]["ips_analyzed"] = len(data.get("records", []))

        elif result.collector == "username_footprint":
            found = data.get("platforms_found", 0)
            summary["stats"]["platforms_found"] = found
            if found >= 8:
                score += 1
                summary["signals"].append(f"Username found on {found} public platforms")

        elif result.collector == "geo_intel":
            summary["stats"]["geo_matches"] = data.get("match_count", 0)
            coords = data.get("coordinates") or {}
            if coords.get("lat") and coords.get("lon"):
                summary["stats"]["coordinates"] = f"{coords['lat']}, {coords['lon']}"

        elif result.collector == "email_intel":
            security = data.get("email_security", {})
            if security.get("has_spf") is False or security.get("has_dmarc") is False:
                score += 1
                summary["signals"].append("Email domain missing SPF or DMARC records")

    if score >= 5:
        summary["level"] = "High"
    elif score >= 2:
        summary["level"] = "Medium"

    return summary
