"""Breach intelligence via Have I Been Pwned (optional API key)."""

from __future__ import annotations

import httpx

from backend.config import settings
from backend.models.schemas import CollectorResult


async def collect_breach_check(email: str) -> CollectorResult:
    email = email.strip().lower()
    if "@" not in email:
        return CollectorResult(
            collector="breach_check",
            status="error",
            error="Invalid email for breach check",
        )

    if not settings.hibp_api_key:
        return CollectorResult(
            collector="breach_check",
            status="success",
            data={
                "email": email,
                "checked": False,
                "breach_count": 0,
                "breaches": [],
                "note": "Set INTELFORGE_HIBP_API_KEY to enable Have I Been Pwned lookup",
            },
        )

    async with httpx.AsyncClient(timeout=settings.request_timeout) as client:
        try:
            response = await client.get(
                f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}",
                headers={
                    "hibp-api-key": settings.hibp_api_key,
                    "User-Agent": "IntelForge-OSINT",
                },
                params={"truncateResponse": "false"},
            )
            if response.status_code == 404:
                return CollectorResult(
                    collector="breach_check",
                    status="success",
                    data={
                        "email": email,
                        "checked": True,
                        "breach_count": 0,
                        "breaches": [],
                        "note": "No breaches found in HIBP database",
                    },
                )
            if response.status_code != 200:
                return CollectorResult(
                    collector="breach_check",
                    status="error",
                    error=f"HIBP API returned {response.status_code}",
                )

            breaches = response.json()
            return CollectorResult(
                collector="breach_check",
                status="success",
                data={
                    "email": email,
                    "checked": True,
                    "breach_count": len(breaches),
                    "breaches": [
                        {
                            "name": b.get("Name"),
                            "domain": b.get("Domain"),
                            "breach_date": b.get("BreachDate"),
                            "pwn_count": b.get("PwnCount"),
                            "data_classes": b.get("DataClasses", []),
                        }
                        for b in breaches
                    ],
                },
            )
        except Exception as exc:
            return CollectorResult(
                collector="breach_check",
                status="error",
                error=str(exc),
            )
