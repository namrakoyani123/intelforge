"""Rule-based intel report when Ollama is unavailable."""

from __future__ import annotations

from backend.models.schemas import CollectorResult, TargetType


def _risk_level(findings: list[str]) -> str:
    high_signals = ("expired", "invalid ssl", "no mx", "disposable", "0 platforms")
    medium_signals = ("partial", "limited", "missing")

    text = " ".join(findings).lower()
    if any(s in text for s in high_signals):
        return "High"
    if any(s in text for s in medium_signals):
        return "Medium"
    return "Low"


def generate_local_report(
    target: str,
    target_type: TargetType,
    results: list[CollectorResult],
) -> str:
    findings: list[str] = []
    analysis: list[str] = []
    recommendations: list[str] = []
    gaps: list[str] = []

    for result in results:
        if result.status == "error":
            findings.append(f"{result.collector}: collection failed — {result.error}")
            gaps.append(f"Re-run {result.collector} when the service is available.")
            continue

        data = result.data

        if result.collector == "domain_intel":
            domain = data.get("domain", target)
            dns = data.get("dns", {})
            ssl = data.get("ssl", {})
            whois = data.get("whois", {})

            findings.append(f"Domain `{domain}` resolved to {len(data.get('resolved_ips', []))} IP address(es).")
            if dns.get("MX"):
                findings.append(f"MX records present ({len(dns['MX'])}): mail infrastructure is configured.")
            else:
                findings.append("No MX records found — email delivery may not be configured.")
                recommendations.append("Verify whether missing MX records are intentional for this domain.")

            if ssl.get("valid"):
                findings.append(
                    f"SSL certificate is valid. Issuer: {ssl.get('issuer')}. Expires: {ssl.get('expires')}."
                )
                if "expired" in str(ssl.get("expires", "")).lower():
                    recommendations.append("Renew the SSL certificate before expiration.")
            else:
                findings.append(f"SSL issue detected: {ssl.get('error', 'certificate invalid or unreachable')}.")
                recommendations.append("Investigate HTTPS configuration and certificate chain.")

            if whois.get("org"):
                findings.append(f"WHOIS organization: {whois['org']} ({whois.get('country', 'N/A')}).")
            if whois.get("expiration_date"):
                findings.append(f"Domain registration expires: {whois['expiration_date']}.")

            txt_records = dns.get("TXT", [])
            if txt_records:
                analysis.append(
                    f"Found {len(txt_records)} TXT records including SPF/verification tokens — indicates third-party service integrations."
                )

        elif result.collector == "username_footprint":
            username = data.get("username", target)
            found = data.get("found_on", [])
            checked = data.get("platforms_checked", 0)

            findings.append(
                f"Username `{username}` found on {len(found)} of {checked} checked public platforms."
            )
            if found:
                findings.append(f"Active presence detected on: {', '.join(found)}.")
                analysis.append("Cross-platform username reuse increases correlation risk for OSINT mapping.")
                recommendations.append(
                    "Review public profiles for overshared personal or organizational information."
                )
            else:
                findings.append("No public platform matches found for this username.")
                gaps.append("Expand platform coverage or try alternate handle variants.")

            for platform in data.get("presence", []):
                meta = platform.get("metadata", {})
                if meta.get("public_repos") is not None:
                    analysis.append(
                        f"GitHub metadata: {meta.get('public_repos')} public repos, "
                        f"{meta.get('followers', 0)} followers."
                    )

        elif result.collector == "email_intel":
            email = data.get("email", target)
            findings.append(f"Email `{email}` has valid format.")
            if data.get("is_disposable"):
                findings.append("Disposable email domain detected — higher fraud/abuse risk.")
                recommendations.append("Treat accounts using disposable domains with elevated scrutiny.")
            if data.get("has_mx"):
                findings.append(f"MX records configured: {', '.join(data.get('mx_records', []))}.")
            else:
                findings.append("No MX records for email domain — delivery likely unsupported.")
            if data.get("domain_intel"):
                findings.append("Linked domain intelligence was collected for deeper infrastructure context.")

        elif result.collector == "geo_intel":
            primary = data.get("primary", {})
            if primary:
                findings.append(f"Primary match: {primary.get('display_name')}.")
                coords = data.get("coordinates", {})
                if coords.get("lat") and coords.get("lon"):
                    findings.append(f"Coordinates: {coords['lat']}, {coords['lon']}.")
                analysis.append(
                    f"Location type: {primary.get('type', 'unknown')} "
                    f"(importance score: {primary.get('importance', 'N/A')})."
                )
            else:
                findings.append("No geocoding matches returned for the query.")
                gaps.append("Try a more specific address or alternate spelling.")

        elif result.collector == "subdomain_enum":
            total = data.get("total_found", 0)
            live = [h for h in data.get("live_hosts", []) if h.get("live")]
            findings.append(f"Subdomain enumeration found {total} unique subdomain(s).")
            findings.append(f"{len(live)} subdomain(s) responded to HTTP/HTTPS probes.")
            if total > 20:
                analysis.append("Large subdomain footprint increases attack surface for misconfigured services.")
                recommendations.append("Audit exposed subdomains and decommission unused hosts.")
            gaps.append("Expand wordlist or integrate additional passive sources for deeper coverage.")

        elif result.collector == "api_discovery":
            count = data.get("endpoints_found", 0)
            findings.append(f"API discovery identified {count} endpoint candidate(s).")
            if count:
                samples = [e.get("url", "") for e in data.get("endpoints", [])[:5]]
                analysis.append(f"Sample endpoints: {', '.join(samples)}.")
                recommendations.append("Review exposed API routes for authentication and rate limiting.")
            else:
                gaps.append("No API endpoints discovered — target may block probing or use non-standard paths.")

        elif result.collector == "credential_scan":
            count = data.get("findings_count", 0)
            scanned = data.get("files_scanned", 0)
            hosts = data.get("hosts_scanned", [])
            findings.append(f"Credential scan checked {scanned} file/path(s) across {len(hosts)} host(s).")
            if count:
                findings.append(f"Potential hardcoded credential pattern(s) detected: {count}.")
                by_type = data.get("findings_by_type", {})
                analysis.append(f"Finding types: {', '.join(f'{k} ({v})' for k, v in by_type.items())}.")
                recommendations.append("Rotate exposed secrets immediately and move credentials to secure vaults.")
            else:
                findings.append("No hardcoded credential patterns found in scanned public files.")

        elif result.collector == "ip_intel":
            records = data.get("records", [])
            findings.append(f"IP/ASN intelligence gathered for {len(records)} address(es).")
            for rec in records[:3]:
                if rec.get("org"):
                    analysis.append(f"{rec.get('ip')}: {rec.get('org')} ({rec.get('asn', 'N/A')}) — {rec.get('country', '')}")

        elif result.collector == "breach_check":
            if data.get("checked") and data.get("breach_count", 0) > 0:
                findings.append(f"Email appears in {data['breach_count']} known breach(es).")
                recommendations.append("Force password reset and enable MFA on affected accounts.")
            elif data.get("checked"):
                findings.append("No breaches found in HIBP for this email.")
            else:
                gaps.append(data.get("note", "Configure HIBP API key for breach lookup."))

    if not recommendations:
        recommendations = [
            "Document findings for authorized defensive review.",
            "Re-scan periodically to detect infrastructure or footprint changes.",
            "Correlate with additional OSINT sources for higher confidence.",
        ]

    risk = _risk_level(findings)

    report = f"""## Executive Summary
Local analysis completed for **{target}** ({target_type.value}). IntelForge processed {len(results)} collector result(s) using the built-in offline rules engine because Ollama was unavailable.

## Key Findings
{chr(10).join(f'- {f}' for f in findings) if findings else '- No findings extracted.'}

## Risk Assessment
**{risk}** — Based on collected public intelligence signals. This is a heuristic assessment; verify manually before action.

## Digital Footprint / Infrastructure Analysis
{chr(10).join(f'- {a}' for a in analysis) if analysis else '- Limited cross-source correlation from available data.'}

## Recommendations
{chr(10).join(f'- {r}' for r in recommendations)}

## Data Gaps & Next Steps
{chr(10).join(f'- {g}' for g in gaps) if gaps else '- Install Ollama and pull a model (e.g. `ollama pull llama3.2`) for deeper AI-powered analysis.'}

---
*Report generated by IntelForge Local Analysis Engine (Ollama fallback mode).*
"""
    return report.strip()
