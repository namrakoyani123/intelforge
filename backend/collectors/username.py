"""Username OSINT collector — public platform presence checks."""

from __future__ import annotations

import asyncio

from backend.collectors.base import client, fetch_head, fetch_json
from backend.models.schemas import CollectorResult

PLATFORMS = [
    {
        "name": "GitHub",
        "url": "https://github.com/{username}",
        "api": "https://api.github.com/users/{username}",
        "type": "api",
    },
    {
        "name": "Reddit",
        "url": "https://www.reddit.com/user/{username}",
        "type": "head",
    },
    {
        "name": "Dev.to",
        "url": "https://dev.to/{username}",
        "type": "head",
    },
    {
        "name": "Hacker News",
        "url": "https://news.ycombinator.com/user?id={username}",
        "type": "head",
    },
    {
        "name": "GitLab",
        "url": "https://gitlab.com/{username}",
        "type": "head",
    },
    {
        "name": "Medium",
        "url": "https://medium.com/@{username}",
        "type": "head",
    },
    {
        "name": "Keybase",
        "url": "https://keybase.io/{username}",
        "type": "head",
    },
    {
        "name": "Pastebin",
        "url": "https://pastebin.com/u/{username}",
        "type": "head",
    },
]


async def _check_platform(http_client, platform: dict, username: str) -> dict:
    name = platform["name"]
    profile_url = platform["url"].format(username=username)
    result = {
        "platform": name,
        "url": profile_url,
        "found": False,
        "status_code": None,
        "metadata": {},
    }

    if platform["type"] == "api":
        api_url = platform["api"].format(username=username)
        status, payload = await fetch_json(
            http_client,
            api_url,
            headers={"Accept": "application/vnd.github+json"},
        )
        result["status_code"] = status
        if status == 200 and isinstance(payload, dict):
            result["found"] = True
            result["metadata"] = {
                "name": payload.get("name"),
                "bio": payload.get("bio"),
                "public_repos": payload.get("public_repos"),
                "followers": payload.get("followers"),
                "following": payload.get("following"),
                "created_at": payload.get("created_at"),
                "location": payload.get("location"),
                "blog": payload.get("blog"),
                "company": payload.get("company"),
            }
    else:
        status = await fetch_head(http_client, profile_url)
        result["status_code"] = status
        if status == 200:
            result["found"] = True

    return result


async def collect_username(username: str) -> CollectorResult:
    username = username.strip().lstrip("@")

    async with client() as http_client:
        checks = [_check_platform(http_client, p, username) for p in PLATFORMS]
        platform_results = await asyncio.gather(*checks)

    found = [p for p in platform_results if p["found"]]

    return CollectorResult(
        collector="username_footprint",
        status="success",
        data={
            "username": username,
            "platforms_checked": len(platform_results),
            "platforms_found": len(found),
            "presence": platform_results,
            "found_on": [p["platform"] for p in found],
        },
    )
