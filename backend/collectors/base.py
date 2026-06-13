"""OSINT collector base utilities."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx

from backend.config import settings
from backend.models.schemas import CollectorResult


async def fetch_json(
    client: httpx.AsyncClient,
    url: str,
    *,
    headers: dict[str, str] | None = None,
) -> tuple[int | None, dict[str, Any] | list[Any] | None]:
    try:
        response = await client.get(url, headers=headers)
        if response.status_code == 200:
            return response.status_code, response.json()
        return response.status_code, None
    except Exception:
        return None, None


async def fetch_head(
    client: httpx.AsyncClient,
    url: str,
) -> int | None:
    try:
        response = await client.head(url, follow_redirects=True)
        return response.status_code
    except Exception:
        return None


async def run_collectors(collectors: list) -> list[CollectorResult]:
    tasks = [collector() for collector in collectors]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    output: list[CollectorResult] = []
    for result in results:
        if isinstance(result, Exception):
            output.append(
                CollectorResult(
                    collector="unknown",
                    status="error",
                    error=str(result),
                )
            )
        else:
            output.append(result)
    return output


def client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=settings.request_timeout,
        follow_redirects=True,
    )
