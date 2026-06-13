"""IP and ASN intelligence via public lookup."""

from __future__ import annotations

import httpx

from backend.config import settings
from backend.models.schemas import CollectorResult


async def collect_ip_intel(ips: list[str]) -> CollectorResult:
    unique_ips = [ip for ip in dict.fromkeys(ips) if ip and ":" not in ip][:5]
    if not unique_ips:
        return CollectorResult(
            collector="ip_intel",
            status="success",
            data={"ips": [], "records": [], "note": "No IPv4 addresses to lookup"},
        )

    records: list[dict] = []
    async with httpx.AsyncClient(timeout=settings.request_timeout) as client:
        for ip in unique_ips:
            try:
                response = await client.get(
                    f"http://ip-api.com/json/{ip}",
                    params={"fields": "status,message,country,regionName,city,isp,org,as,reverse,query"},
                )
                if response.status_code == 200:
                    data = response.json()
                    if data.get("status") == "success":
                        records.append({
                            "ip": ip,
                            "country": data.get("country"),
                            "region": data.get("regionName"),
                            "city": data.get("city"),
                            "isp": data.get("isp"),
                            "org": data.get("org"),
                            "asn": data.get("as"),
                            "reverse_dns": data.get("reverse"),
                        })
            except Exception:
                records.append({"ip": ip, "error": "lookup failed"})

    return CollectorResult(
        collector="ip_intel",
        status="success",
        data={"ips": unique_ips, "records": records},
    )
