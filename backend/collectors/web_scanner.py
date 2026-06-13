"""Web scanner — subdomain enum, multi-host API discovery, credential scan."""

from __future__ import annotations

import asyncio
import json
import re
import time
from urllib.parse import urljoin, urlparse

import dns.resolver
import httpx

from backend.collectors.base import client
from backend.collectors.wordlists import (
    COMMON_API_PATHS,
    COMMON_SUBDOMAINS,
    OPENAPI_PATHS,
    PRIORITY_SUBDOMAIN_KEYWORDS,
    SCAN_EXTENSIONS,
    SENSITIVE_PATHS,
)
from backend.config import settings
from backend.models.schemas import CollectorResult

CREDENTIAL_PATTERNS = [
    ("api_key", re.compile(r"(?i)(api[_-]?key|apikey)\s*[:=]\s*['\"]([^'\"]{8,})['\"]")),
    ("password", re.compile(r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"]([^'\"]{4,})['\"]")),
    ("secret", re.compile(r"(?i)(secret|client_secret)\s*[:=]\s*['\"]([^'\"]{8,})['\"]")),
    ("token", re.compile(r"(?i)(access[_-]?token|auth[_-]?token|bearer)\s*[:=]\s*['\"]([^'\"]{8,})['\"]")),
    ("aws_key", re.compile(r"(AKIA[0-9A-Z]{16})")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("connection_string", re.compile(r"(?i)(mongodb(\+srv)?|mysql|postgres(ql)?|redis)://[^\s'\"]+")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("generic_credential", re.compile(r"(?i)(credential|auth)\s*[:=]\s*['\"]([^'\"]{8,})['\"]")),
]

API_URL_PATTERN = re.compile(
    r"(?:fetch|axios\.(?:get|post|put|delete)|XMLHttpRequest|\.open)\s*\(\s*['\"]([^'\"]+)['\"]"
    r"|['\"](/api[^'\"]{0,120})['\"]"
    r"|['\"](https?://[^'\"]+/api[^'\"]{0,120})['\"]",
    re.IGNORECASE,
)

LINK_PATTERN = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)


def _normalize_domain(target: str) -> str:
    target = target.strip().lower()
    target = re.sub(r"^https?://", "", target)
    return target.split("/")[0].split(":")[0]


def _mask_value(value: str) -> str:
    value = value.strip()
    if len(value) <= 6:
        return "***"
    return f"{value[:4]}***{value[-2:]}"


def _dns_resolves(fqdn: str) -> str | None:
    for rtype in ("A", "AAAA", "CNAME"):
        try:
            answers = dns.resolver.resolve(fqdn, rtype)
            return str(answers[0])
        except Exception:
            continue
    return None


def _is_api_candidate(url: str) -> bool:
    lower = url.lower()
    return any(
        token in lower
        for token in ("/api", "/v1", "/v2", "/v3", "/graphql", "/rest", "/swagger", "/openapi", "/rpc", "/ws")
    )


def _extract_urls_from_html(html: str, base_url: str) -> set[str]:
    urls: set[str] = set()
    for match in LINK_PATTERN.findall(html):
        if match.startswith(("http://", "https://", "/")):
            urls.add(urljoin(base_url, match))
    for match in API_URL_PATTERN.findall(html):
        if isinstance(match, tuple):
            match = next((m for m in match if m), "")
        if match:
            urls.add(urljoin(base_url, match))
    return urls


def _parse_openapi_paths(content: str, base_url: str) -> list[dict]:
    endpoints: list[dict] = []
    try:
        spec = json.loads(content)
    except json.JSONDecodeError:
        return endpoints

    paths = spec.get("paths", {})
    base_path = spec.get("basePath", "") or ""
    for path, methods in paths.items():
        if not isinstance(methods, dict):
            continue
        full_path = f"{base_path}{path}".replace("//", "/")
        url = urljoin(base_url, full_path)
        for method in methods:
            if method.lower() in ("get", "post", "put", "delete", "patch", "options", "head"):
                endpoints.append({
                    "url": url,
                    "method": method.upper(),
                    "source": "openapi_spec",
                    "protected": False,
                })
    return endpoints


def _select_scan_hosts(domain: str, subdomain_data: dict) -> list[str]:
    hosts: list[str] = [domain]
    subdomains = subdomain_data.get("subdomains", [])
    live_hosts = subdomain_data.get("live_hosts", [])

    for entry in subdomains:
        sub = entry.get("subdomain", "")
        if any(kw in sub for kw in PRIORITY_SUBDOMAIN_KEYWORDS) and sub not in hosts:
            hosts.append(sub)

    for entry in live_hosts:
        if entry.get("live"):
            sub = entry.get("subdomain", "")
            if sub and sub not in hosts:
                hosts.append(sub)

    return hosts[: settings.scan_max_hosts]


async def _fetch_crt_subdomains(domain: str, http_client: httpx.AsyncClient) -> list[str]:
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        response = await http_client.get(url, timeout=settings.crt_sh_timeout)
        if response.status_code != 200:
            return []
        entries = response.json()
        found: set[str] = set()
        for entry in entries:
            name = entry.get("name_value", "")
            for part in name.split("\n"):
                part = part.strip().lower().removeprefix("*.")
                if part.endswith(f".{domain}") or part == domain:
                    found.add(part)
        return sorted(found)[: settings.scan_max_subdomains]
    except Exception:
        return []


async def _bruteforce_subdomains(domain: str) -> list[dict]:
    async def check(prefix: str) -> dict | None:
        fqdn = f"{prefix}.{domain}"
        record = await asyncio.to_thread(_dns_resolves, fqdn)
        if record:
            return {"subdomain": fqdn, "record": record, "source": "dns_bruteforce"}
        return None

    results = await asyncio.gather(*[check(p) for p in COMMON_SUBDOMAINS])
    return [r for r in results if r]


async def collect_subdomains(domain: str, http_client: httpx.AsyncClient) -> CollectorResult:
    started = time.perf_counter()
    crt_subs = await _fetch_crt_subdomains(domain, http_client)
    bruteforce = await _bruteforce_subdomains(domain)

    merged: dict[str, dict] = {}
    for sub in crt_subs:
        merged[sub] = {"subdomain": sub, "source": "crt.sh"}
    for entry in bruteforce:
        merged[entry["subdomain"]] = entry

    live_checks = []
    probe_limit = min(len(merged), settings.scan_live_subdomain_probes)
    for sub in list(merged.keys())[:probe_limit]:
        live = {"subdomain": sub, "live": False}
        try:
            response = await http_client.head(f"https://{sub}", timeout=8.0)
            live.update({"https_status": response.status_code, "live": True})
        except Exception:
            try:
                response = await http_client.head(f"http://{sub}", timeout=8.0)
                live.update({"http_status": response.status_code, "live": True})
            except Exception:
                pass
        live_checks.append(live)

    duration = round(time.perf_counter() - started, 2)
    return CollectorResult(
        collector="subdomain_enum",
        status="success",
        data={
            "domain": domain,
            "total_found": len(merged),
            "crt_sh_count": len(crt_subs),
            "dns_bruteforce_count": len(bruteforce),
            "subdomains": sorted(merged.values(), key=lambda x: x["subdomain"]),
            "live_hosts": live_checks,
            "live_count": sum(1 for h in live_checks if h.get("live")),
            "duration_seconds": duration,
            "phase": "subdomain_enum",
        },
    )


async def _probe_path(
    http_client: httpx.AsyncClient,
    base_url: str,
    path: str,
    semaphore: asyncio.Semaphore,
    host_label: str,
) -> dict | None:
    async with semaphore:
        url = urljoin(base_url, path)
        try:
            response = await http_client.get(url, timeout=settings.request_timeout)
            if response.status_code < 500:
                protected = response.status_code in (401, 403, 405)
                if response.status_code < 400 or protected:
                    return {
                        "url": url,
                        "host": host_label,
                        "status": response.status_code,
                        "content_type": response.headers.get("content-type", ""),
                        "size": len(response.content),
                        "protected": protected,
                    }
        except Exception:
            pass
        return None


async def _scan_host_apis(
    http_client: httpx.AsyncClient,
    host: str,
    semaphore: asyncio.Semaphore,
    seen: set[str],
    discovered: list[dict],
) -> None:
    for scheme in ("https", "http"):
        base_url = f"{scheme}://{host}"
        homepage_html = ""
        try:
            response = await http_client.get(base_url, timeout=settings.request_timeout)
            base_url = str(response.url)
            homepage_html = response.text[:250_000]
            break
        except Exception:
            continue
    else:
        return

    for path in ["/robots.txt", "/sitemap.xml", "/sitemap_index.xml"]:
        try:
            resp = await http_client.get(urljoin(base_url, path), timeout=10.0)
            if resp.status_code == 200:
                url = urljoin(base_url, path)
                if url not in seen:
                    discovered.append({
                        "url": url, "host": host, "status": resp.status_code,
                        "source": "well_known", "preview": resp.text[:200],
                    })
                    seen.add(url)
        except Exception:
            pass

    probes = await asyncio.gather(
        *[_probe_path(http_client, base_url, p, semaphore, host) for p in COMMON_API_PATHS]
    )
    for hit in probes:
        if hit and hit["url"] not in seen:
            hit["source"] = "common_path"
            discovered.append(hit)
            seen.add(hit["url"])

    for oa_path in OPENAPI_PATHS:
        try:
            resp = await http_client.get(urljoin(base_url, oa_path), timeout=10.0)
            if resp.status_code == 200 and "json" in resp.headers.get("content-type", ""):
                for ep in _parse_openapi_paths(resp.text, base_url):
                    ep["host"] = host
                    if ep["url"] not in seen:
                        discovered.append(ep)
                        seen.add(ep["url"])
        except Exception:
            pass

    for url in _extract_urls_from_html(homepage_html, base_url):
        if _is_api_candidate(url) and url not in seen:
            discovered.append({"url": url, "host": host, "source": "html_parse", "status": "linked"})
            seen.add(url)

    js_urls = [u for u in _extract_urls_from_html(homepage_html, base_url) if u.endswith(".js")]
    js_urls = js_urls[: settings.scan_max_js_files]
    for js_url in js_urls:
        try:
            resp = await http_client.get(js_url, timeout=10.0)
            if resp.status_code == 200:
                for match in API_URL_PATTERN.findall(resp.text[:200_000]):
                    if isinstance(match, tuple):
                        match = next((m for m in match if m), "")
                    if match and _is_api_candidate(match):
                        full = urljoin(js_url, match)
                        if full not in seen:
                            discovered.append({"url": full, "host": host, "source": "javascript", "from": js_url})
                            seen.add(full)
        except Exception:
            continue


async def collect_api_endpoints(
    domain: str,
    http_client: httpx.AsyncClient,
    hosts: list[str],
) -> CollectorResult:
    started = time.perf_counter()
    discovered: list[dict] = []
    seen: set[str] = set()
    semaphore = asyncio.Semaphore(settings.scan_concurrency)

    await asyncio.gather(
        *[_scan_host_apis(http_client, host, semaphore, seen, discovered) for host in hosts]
    )

    by_host: dict[str, int] = {}
    for ep in discovered:
        h = ep.get("host", domain)
        by_host[h] = by_host.get(h, 0) + 1

    duration = round(time.perf_counter() - started, 2)
    capped = discovered[: settings.scan_max_endpoints]

    return CollectorResult(
        collector="api_discovery",
        status="success",
        data={
            "domain": domain,
            "hosts_scanned": hosts,
            "hosts_scanned_count": len(hosts),
            "endpoints_found": len(discovered),
            "endpoints_by_host": by_host,
            "protected_count": sum(1 for e in discovered if e.get("protected")),
            "endpoints": capped,
            "duration_seconds": duration,
            "phase": "api_discovery",
        },
    )


def _scan_content_for_credentials(content: str, source_url: str) -> list[dict]:
    findings: list[dict] = []
    for name, pattern in CREDENTIAL_PATTERNS:
        for match in pattern.finditer(content):
            if match.lastindex and match.lastindex >= 1:
                raw = match.group(match.lastindex)
            else:
                raw = match.group(0)
            if raw and len(raw) > 3:
                findings.append({
                    "type": name,
                    "source": source_url,
                    "masked_value": _mask_value(raw),
                    "context": content[max(0, match.start() - 30): match.end() + 30].replace("\n", " ")[:120],
                })
    return findings


async def _scan_url_for_credentials(
    http_client: httpx.AsyncClient,
    url: str,
    semaphore: asyncio.Semaphore,
) -> list[dict]:
    async with semaphore:
        try:
            response = await http_client.get(url, timeout=settings.request_timeout)
            if response.status_code != 200:
                return []
            content_type = response.headers.get("content-type", "")
            path = urlparse(url).path.lower()
            ext = path.rsplit(".", 1)[-1] if "." in path else ""
            if ext not in {e.lstrip(".") for e in SCAN_EXTENSIONS} and "json" not in content_type and "javascript" not in content_type:
                if not any(path.endswith(p.strip("/")) or p in path for p in SENSITIVE_PATHS):
                    return []
            return _scan_content_for_credentials(response.text[:300_000], url)
        except Exception:
            return []


async def collect_credential_scan(
    domain: str,
    http_client: httpx.AsyncClient,
    hosts: list[str],
) -> CollectorResult:
    started = time.perf_counter()
    targets: list[str] = []

    for host in hosts[: settings.scan_cred_hosts]:
        base = f"https://{host}"
        try:
            await http_client.get(base, timeout=8.0)
        except Exception:
            base = f"http://{host}"
        targets.extend(urljoin(base, p) for p in SENSITIVE_PATHS)
        try:
            home = await http_client.get(base, timeout=12.0)
            if home.status_code == 200:
                for link in _extract_urls_from_html(home.text[:200_000], base):
                    path = urlparse(link).path.lower()
                    if any(path.endswith(ext) for ext in SCAN_EXTENSIONS):
                        targets.append(link)
        except Exception:
            pass

    targets = list(dict.fromkeys(targets))[: settings.scan_max_cred_targets]
    semaphore = asyncio.Semaphore(settings.scan_concurrency)
    results = await asyncio.gather(
        *[_scan_url_for_credentials(http_client, url, semaphore) for url in targets]
    )

    all_findings: list[dict] = []
    for batch in results:
        all_findings.extend(batch)

    by_type: dict[str, int] = {}
    for finding in all_findings:
        by_type[finding["type"]] = by_type.get(finding["type"], 0) + 1

    duration = round(time.perf_counter() - started, 2)
    return CollectorResult(
        collector="credential_scan",
        status="success",
        data={
            "domain": domain,
            "hosts_scanned": hosts[: settings.scan_cred_hosts],
            "files_scanned": len(targets),
            "extensions_checked": sorted(SCAN_EXTENSIONS),
            "findings_count": len(all_findings),
            "findings_by_type": by_type,
            "findings": all_findings[:50],
            "duration_seconds": duration,
            "phase": "credential_scan",
            "note": "Values are masked. Use only on systems you are authorized to test.",
        },
    )


async def collect_web_scan(target: str) -> list[CollectorResult]:
    domain = _normalize_domain(target)
    async with client() as http_client:
        subdomain_result = await collect_subdomains(domain, http_client)
        scan_hosts = _select_scan_hosts(domain, subdomain_result.data)
        api_result = await collect_api_endpoints(domain, http_client, scan_hosts)
        cred_result = await collect_credential_scan(domain, http_client, scan_hosts)
    return [subdomain_result, api_result, cred_result]
