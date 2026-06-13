"""Username OSINT collector — deep public platform footprint."""

from __future__ import annotations

import asyncio
import re
import time

import httpx

from backend.collectors.base import client, fetch_head, fetch_json
from backend.config import settings
from backend.models.schemas import CollectorResult

PLATFORMS = [
    {"name": "GitHub", "url": "https://github.com/{username}", "api": "https://api.github.com/users/{username}", "type": "api"},
    {"name": "Reddit", "url": "https://www.reddit.com/user/{username}", "type": "head"},
    {"name": "Dev.to", "url": "https://dev.to/{username}", "type": "head"},
    {"name": "GitLab", "url": "https://gitlab.com/{username}", "type": "head"},
    {"name": "Medium", "url": "https://medium.com/@{username}", "type": "head"},
    {"name": "Keybase", "url": "https://keybase.io/{username}", "type": "head"},
    {"name": "Pastebin", "url": "https://pastebin.com/u/{username}", "type": "head"},
    {"name": "Hacker News", "url": "https://news.ycombinator.com/user?id={username}", "type": "head"},
    {"name": "Stack Overflow", "url": "https://stackoverflow.com/users/{username}", "type": "head"},
    {"name": "npm", "url": "https://www.npmjs.com/~/{username}", "type": "head"},
    {"name": "PyPI", "url": "https://pypi.org/user/{username}/", "type": "head"},
    {"name": "Docker Hub", "url": "https://hub.docker.com/u/{username}", "type": "head"},
    {"name": "Twitch", "url": "https://www.twitch.tv/{username}", "type": "head"},
    {"name": "YouTube", "url": "https://www.youtube.com/@{username}", "type": "head"},
    {"name": "CodePen", "url": "https://codepen.io/{username}", "type": "head"},
    {"name": "Replit", "url": "https://replit.com/@{username}", "type": "head"},
    {"name": "Gravatar", "url": "https://en.gravatar.com/{username}", "type": "head"},
    {"name": "About.me", "url": "https://about.me/{username}", "type": "head"},
    {"name": "Behance", "url": "https://www.behance.net/{username}", "type": "head"},
    {"name": "Dribbble", "url": "https://dribbble.com/{username}", "type": "head"},
    {"name": "Pinterest", "url": "https://www.pinterest.com/{username}/", "type": "head"},
    {"name": "Flickr", "url": "https://www.flickr.com/people/{username}/", "type": "head"},
    {"name": "SoundCloud", "url": "https://soundcloud.com/{username}", "type": "head"},
    {"name": "Spotify", "url": "https://open.spotify.com/user/{username}", "type": "head"},
    {"name": "Steam", "url": "https://steamcommunity.com/id/{username}", "type": "head"},
    {"name": "X", "url": "https://x.com/{username}", "type": "head"},
    {"name": "Instagram", "url": "https://www.instagram.com/{username}/", "type": "head"},
    {"name": "TikTok", "url": "https://www.tiktok.com/@{username}", "type": "head"},
    {"name": "LinkedIn", "url": "https://www.linkedin.com/in/{username}", "type": "head"},
    {"name": "Mastodon.social", "url": "https://mastodon.social/@{username}", "type": "head"},
    {"name": "GitHub Gist", "url": "https://gist.github.com/{username}", "type": "head"},
    {"name": "Hugging Face", "url": "https://huggingface.co/{username}", "type": "head"},
    {"name": "Kaggle", "url": "https://www.kaggle.com/{username}", "type": "head"},
    {"name": "Product Hunt", "url": "https://www.producthunt.com/@{username}", "type": "head"},
    {"name": "Linktree", "url": "https://linktr.ee/{username}", "type": "head"},
]

GITHUB_HEADERS = {
    "Accept": "application/vnd.github+json",
    "User-Agent": settings.nominatim_user_agent,
}

NOT_FOUND_HINTS = (
    "page not found",
    "doesn't exist",
    "does not exist",
    "user not found",
    "404",
    "this page isn't available",
    "couldn't find",
)


async def _check_platform(http_client: httpx.AsyncClient, platform: dict, username: str) -> dict:
    profile_url = platform["url"].format(username=username)
    result = {
        "platform": platform["name"],
        "url": profile_url,
        "found": False,
        "status_code": None,
        "method": platform["type"],
        "metadata": {},
    }

    if platform["type"] == "api":
        api_url = platform["api"].format(username=username)
        status, payload = await fetch_json(http_client, api_url, headers=GITHUB_HEADERS)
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


async def _verify_with_get(
    http_client: httpx.AsyncClient,
    platform: dict,
    username: str,
    semaphore: asyncio.Semaphore,
) -> dict | None:
    async with semaphore:
        url = platform["url"].format(username=username)
        try:
            response = await http_client.get(url, timeout=settings.request_timeout, follow_redirects=True)
            snippet = response.text[:1500].lower()
            if response.status_code != 200:
                return None
            if any(hint in snippet for hint in NOT_FOUND_HINTS):
                return None
            return {
                "platform": platform["name"],
                "url": str(response.url),
                "found": True,
                "status_code": response.status_code,
                "method": "get_verify",
                "metadata": {"title": _extract_title(response.text[:5000])},
            }
        except Exception:
            return None


def _extract_title(html: str) -> str | None:
    match = re.search(r"<title[^>]*>([^<]{1,120})</title>", html, re.IGNORECASE)
    return match.group(1).strip() if match else None


async def _github_deep_dive(http_client: httpx.AsyncClient, username: str) -> dict:
    sections: dict[str, object] = {}
    endpoints = [
        ("repos", f"https://api.github.com/users/{username}/repos?per_page=30&sort=updated"),
        ("gists", f"https://api.github.com/users/{username}/gists?per_page=20"),
        ("organizations", f"https://api.github.com/users/{username}/orgs"),
        ("events", f"https://api.github.com/users/{username}/events/public?per_page=20"),
        ("starred", f"https://api.github.com/users/{username}/starred?per_page=20"),
    ]
    for name, url in endpoints:
        await asyncio.sleep(0.6)
        status, payload = await fetch_json(http_client, url, headers=GITHUB_HEADERS)
        if status == 200 and isinstance(payload, list):
            sections[name] = {
                "count": len(payload),
                "sample": [
                    {
                        "name": item.get("name") or item.get("full_name"),
                        "language": item.get("language"),
                        "updated_at": item.get("updated_at"),
                        "type": item.get("type"),
                    }
                    for item in payload[:8]
                    if isinstance(item, dict)
                ],
            }
        else:
            sections[name] = {"count": 0, "status_code": status}

    return sections


async def _enrich_found_profiles(
    http_client: httpx.AsyncClient,
    username: str,
    presence: list[dict],
    semaphore: asyncio.Semaphore,
) -> list[dict]:
    links: list[dict] = []
    targets = [p for p in presence if p.get("found")][: settings.username_profile_enrich_limit]

    async def enrich(entry: dict) -> None:
        async with semaphore:
            try:
                response = await http_client.get(
                    entry["url"],
                    timeout=settings.request_timeout,
                    follow_redirects=True,
                )
                if response.status_code != 200:
                    return
                found_urls = set(re.findall(r"https?://[^\s\"'<>]{8,120}", response.text[:100_000]))
                external = [
                    u for u in found_urls
                    if username.lower() in u.lower() or "github.com" in u or "gitlab.com" in u
                ]
                if external:
                    links.append({
                        "platform": entry["platform"],
                        "linked_urls": sorted(external)[:10],
                    })
            except Exception:
                return

    await asyncio.gather(*[enrich(entry) for entry in targets])
    return links


async def _run_batched(
    tasks: list,
    *,
    batch_size: int,
    delay_seconds: float,
) -> list:
    results: list = []
    for index in range(0, len(tasks), batch_size):
        batch = tasks[index : index + batch_size]
        results.extend(await asyncio.gather(*batch))
        if index + batch_size < len(tasks):
            await asyncio.sleep(delay_seconds)
    return results


async def collect_username(username: str) -> CollectorResult:
    username = username.strip().lstrip("@")
    started = time.perf_counter()
    semaphore = asyncio.Semaphore(settings.scan_concurrency)
    batch_size = settings.username_batch_size
    batch_delay = settings.username_batch_delay_seconds

    async with client() as http_client:
        head_tasks = [
            _check_platform(http_client, platform, username) for platform in PLATFORMS
        ]
        platform_results = await _run_batched(
            head_tasks,
            batch_size=batch_size,
            delay_seconds=batch_delay,
        )
        platform_map = {entry["platform"]: entry for entry in platform_results}

        get_tasks = [
            _verify_with_get(http_client, platform, username, semaphore)
            for platform in PLATFORMS
        ]
        get_verified = await _run_batched(
            get_tasks,
            batch_size=batch_size,
            delay_seconds=batch_delay,
        )
        for entry in get_verified:
            if entry and (
                not platform_map[entry["platform"]]["found"]
                or entry.get("method") == "get_verify"
            ):
                if entry.get("found"):
                    platform_map[entry["platform"]] = entry

        final_presence = list(platform_map.values())
        github_deep = await _github_deep_dive(http_client, username)
        profile_links = await _enrich_found_profiles(
            http_client,
            username,
            final_presence,
            semaphore,
        )

    found = [entry for entry in final_presence if entry.get("found")]
    duration = round(time.perf_counter() - started, 2)

    return CollectorResult(
        collector="username_footprint",
        status="success",
        data={
            "username": username,
            "platforms_checked": len(PLATFORMS),
            "platforms_found": len(found),
            "presence": final_presence,
            "found_on": [entry["platform"] for entry in found],
            "github_deep": github_deep,
            "profile_links": profile_links,
            "get_verified_count": sum(1 for entry in get_verified if entry),
            "duration_seconds": duration,
            "phase": "username_footprint",
        },
    )
