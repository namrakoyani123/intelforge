"""Geolocation OSINT collector — multi-source deep geocoding."""

from __future__ import annotations

import asyncio
import re
import time
from urllib.parse import quote

import httpx

from backend.collectors.base import client, fetch_json
from backend.config import settings
from backend.models.schemas import CollectorResult


def _expand_location_queries(location: str) -> list[str]:
    location = location.strip()
    queries = [location]

    lowered = location.lower()
    if "black hat" in lowered and "vegas" in lowered:
        queries.extend(["Las Vegas, Nevada, USA", "Las Vegas Convention Center, Nevada"])

    without_noise = re.sub(
        r"\b(black hat|conference|event|usa|u\.s\.a|united states)\b",
        "",
        location,
        flags=re.IGNORECASE,
    )
    without_noise = re.sub(r"\s{2,}", " ", without_noise).strip(" ,")
    if without_noise and without_noise.lower() != lowered:
        queries.append(without_noise if "," in without_noise else f"{without_noise}, USA")

    parts = [part.strip() for part in location.split(",") if part.strip()]
    if len(parts) >= 2:
        queries.append(", ".join(parts[-2:]))
    if parts:
        queries.append(parts[0])

    deduped: list[str] = []
    seen: set[str] = set()
    for query in queries:
        key = query.lower()
        if key not in seen and len(query) >= 2:
            seen.add(key)
            deduped.append(query)
    return deduped[: settings.geo_max_query_variants]


async def _nominatim_search(
    http_client: httpx.AsyncClient,
    query: str,
    *,
    limit: int = 5,
) -> list[dict]:
    encoded = quote(query)
    url = (
        f"https://nominatim.openstreetmap.org/search"
        f"?q={encoded}&format=json&addressdetails=1&limit={limit}"
    )
    headers = {"User-Agent": settings.nominatim_user_agent}
    status, results = await fetch_json(http_client, url, headers=headers)
    if status != 200 or not isinstance(results, list):
        return []

    matches: list[dict] = []
    for entry in results:
        if not isinstance(entry, dict):
            continue
        matches.append(
            {
                "source": "nominatim",
                "query": query,
                "display_name": entry.get("display_name"),
                "lat": entry.get("lat"),
                "lon": entry.get("lon"),
                "type": entry.get("type"),
                "class": entry.get("class"),
                "importance": entry.get("importance"),
                "address": entry.get("address", {}),
                "boundingbox": entry.get("boundingbox"),
                "osm_type": entry.get("osm_type"),
                "osm_id": entry.get("osm_id"),
            }
        )
    return matches


async def _open_meteo_search(http_client: httpx.AsyncClient, query: str) -> list[dict]:
    url = "https://geocoding-api.open-meteo.com/v1/search"
    try:
        response = await http_client.get(
            url,
            params={"name": query, "count": 5, "language": "en", "format": "json"},
            timeout=settings.request_timeout,
        )
        if response.status_code != 200:
            return []
        payload = response.json()
        results = payload.get("results") or []
        matches: list[dict] = []
        for entry in results:
            if not isinstance(entry, dict):
                continue
            matches.append(
                {
                    "source": "open_meteo",
                    "query": query,
                    "display_name": ", ".join(
                        filter(
                            None,
                            [
                                entry.get("name"),
                                entry.get("admin1"),
                                entry.get("country"),
                            ],
                        )
                    ),
                    "lat": entry.get("latitude"),
                    "lon": entry.get("longitude"),
                    "type": entry.get("feature_code"),
                    "importance": entry.get("population"),
                    "address": {
                        "country": entry.get("country"),
                        "state": entry.get("admin1"),
                    },
                    "timezone": entry.get("timezone"),
                }
            )
        return matches
    except Exception:
        return []


async def _reverse_geocode(http_client: httpx.AsyncClient, lat: str, lon: str) -> dict | None:
    url = (
        "https://nominatim.openstreetmap.org/reverse"
        f"?lat={lat}&lon={lon}&format=json&addressdetails=1"
    )
    headers = {"User-Agent": settings.nominatim_user_agent}
    status, payload = await fetch_json(http_client, url, headers=headers)
    if status != 200 or not isinstance(payload, dict):
        return None
    return {
        "display_name": payload.get("display_name"),
        "address": payload.get("address", {}),
        "lat": lat,
        "lon": lon,
    }


async def _timezone_lookup(http_client: httpx.AsyncClient, lat: str, lon: str) -> dict | None:
    try:
        response = await http_client.get(
            "https://timeapi.io/api/TimeZone/coordinate",
            params={"latitude": lat, "longitude": lon},
            timeout=settings.request_timeout,
        )
        if response.status_code != 200:
            return None
        payload = response.json()
        return {
            "time_zone": payload.get("timeZone"),
            "current_local_time": payload.get("currentLocalTime"),
        }
    except Exception:
        return None


async def _photon_search(http_client: httpx.AsyncClient, query: str) -> list[dict]:
    try:
        response = await http_client.get(
            "https://photon.komoot.io/api/",
            params={"q": query, "limit": 5},
            timeout=settings.request_timeout,
        )
        if response.status_code != 200:
            return []
        features = response.json().get("features") or []
        matches: list[dict] = []
        for feature in features:
            if not isinstance(feature, dict):
                continue
            props = feature.get("properties") or {}
            coords = (feature.get("geometry") or {}).get("coordinates") or []
            matches.append(
                {
                    "source": "photon",
                    "query": query,
                    "display_name": ", ".join(
                        filter(
                            None,
                            [
                                props.get("name"),
                                props.get("city"),
                                props.get("state"),
                                props.get("country"),
                            ],
                        )
                    ),
                    "lat": coords[1] if len(coords) > 1 else None,
                    "lon": coords[0] if len(coords) else None,
                    "type": props.get("type"),
                    "importance": props.get("rank"),
                    "address": {
                        "country": props.get("country"),
                        "state": props.get("state"),
                        "city": props.get("city"),
                    },
                }
            )
        return matches
    except Exception:
        return []


async def _nearby_search(http_client: httpx.AsyncClient, lat: str, lon: str) -> list[dict]:
    headers = {"User-Agent": settings.nominatim_user_agent}
    nearby_queries = [
        f"convention center near {lat},{lon}",
        f"airport near {lat},{lon}",
        f"hotel near {lat},{lon}",
        f"university near {lat},{lon}",
        f"hospital near {lat},{lon}",
        f"stadium near {lat},{lon}",
        f"train station near {lat},{lon}",
        f"landmark near {lat},{lon}",
    ][: settings.geo_nearby_queries]
    results: list[dict] = []
    for query in nearby_queries:
        await asyncio.sleep(settings.nominatim_delay_seconds)
        encoded = quote(query)
        url = f"https://nominatim.openstreetmap.org/search?q={encoded}&format=json&limit=3"
        status, payload = await fetch_json(http_client, url, headers=headers)
        if status == 200 and isinstance(payload, list):
            for entry in payload[:2]:
                if isinstance(entry, dict):
                    results.append(
                        {
                            "query": query,
                            "display_name": entry.get("display_name"),
                            "type": entry.get("type"),
                        }
                    )
        results.extend(await _photon_search(http_client, query))
    return results


async def collect_location(location: str) -> CollectorResult:
    location = location.strip()
    started = time.perf_counter()
    queries = _expand_location_queries(location)
    all_matches: list[dict] = []

    async with client() as http_client:
        for index, query in enumerate(queries):
            if index > 0:
                await asyncio.sleep(settings.nominatim_delay_seconds)
            all_matches.extend(await _nominatim_search(http_client, query))
            all_matches.extend(await _open_meteo_search(http_client, query))
            all_matches.extend(await _photon_search(http_client, query))

        if not all_matches:
            duration = round(time.perf_counter() - started, 2)
            return CollectorResult(
                collector="geo_intel",
                status="error",
                error="Location not found across Nominatim and Open-Meteo",
                data={"query": location, "queries_tried": queries, "duration_seconds": duration},
            )

        primary = all_matches[0]
        lat = str(primary.get("lat") or "")
        lon = str(primary.get("lon") or "")

        reverse = None
        timezone = None
        nearby: list[dict] = []
        if lat and lon:
            await asyncio.sleep(settings.nominatim_delay_seconds)
            reverse = await _reverse_geocode(http_client, lat, lon)
            timezone = await _timezone_lookup(http_client, lat, lon)
            nearby = await _nearby_search(http_client, lat, lon)

    duration = round(time.perf_counter() - started, 2)
    return CollectorResult(
        collector="geo_intel",
        status="success",
        data={
            "query": location,
            "queries_tried": queries,
            "match_count": len(all_matches),
            "primary": primary,
            "matches": all_matches[:15],
            "coordinates": {"lat": lat, "lon": lon} if lat and lon else None,
            "reverse_geocode": reverse,
            "timezone": timezone,
            "nearby_places": nearby,
            "sources_used": sorted({match.get("source", "unknown") for match in all_matches}),
            "duration_seconds": duration,
            "phase": "geo_intel",
        },
    )
