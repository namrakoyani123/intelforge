"""Geolocation OSINT collector — Nominatim geocoding."""

from __future__ import annotations

from urllib.parse import quote

from backend.collectors.base import client, fetch_json
from backend.config import settings
from backend.models.schemas import CollectorResult


async def collect_location(location: str) -> CollectorResult:
    location = location.strip()
    encoded = quote(location)
    url = f"https://nominatim.openstreetmap.org/search?q={encoded}&format=json&addressdetails=1&limit=5"

    headers = {"User-Agent": settings.nominatim_user_agent}

    async with client() as http_client:
        status, results = await fetch_json(http_client, url, headers=headers)

    if status != 200 or not results:
        return CollectorResult(
            collector="geo_intel",
            status="error",
            error="Location not found or geocoding service unavailable",
        )

    matches = []
    for entry in results:
        if not isinstance(entry, dict):
            continue
        matches.append(
            {
                "display_name": entry.get("display_name"),
                "lat": entry.get("lat"),
                "lon": entry.get("lon"),
                "type": entry.get("type"),
                "importance": entry.get("importance"),
                "address": entry.get("address", {}),
                "boundingbox": entry.get("boundingbox"),
            }
        )

    primary = matches[0] if matches else {}

    return CollectorResult(
        collector="geo_intel",
        status="success",
        data={
            "query": location,
            "match_count": len(matches),
            "primary": primary,
            "matches": matches,
            "coordinates": {
                "lat": primary.get("lat"),
                "lon": primary.get("lon"),
            }
            if primary
            else None,
        },
    )
