"""Offline AI report generation via Ollama."""

from __future__ import annotations

import json

import httpx

from backend.config import settings
from backend.models.schemas import CollectorResult, TargetType

SYSTEM_PROMPT = """You are IntelForge, an ethical OSINT analyst assistant for defensive security research.
Analyze the provided intelligence data and produce a structured report.

Rules:
- Only analyze the data provided; do not invent facts.
- Focus on defensive insights, exposure risks, and actionable recommendations.
- Flag uncertainty when data is incomplete.
- This is for authorized, educational, and defensive security purposes only.

Format your report with these sections:
## Executive Summary
## Key Findings
## Risk Assessment (Low/Medium/High with justification)
## Digital Footprint / Infrastructure Analysis
## Recommendations
## Data Gaps & Next Steps
"""


def _build_user_prompt(
    target: str,
    target_type: TargetType,
    results: list[CollectorResult],
) -> str:
    payload = {
        "target": target,
        "target_type": target_type.value,
        "collector_results": [r.model_dump() for r in results],
    }
    return (
        "Generate an intelligence report from the following OSINT collection data:\n\n"
        f"{json.dumps(payload, indent=2, default=str)}"
    )


async def check_ollama_health() -> tuple[bool, list[str]]:
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(f"{settings.ollama_base_url}/api/tags")
            if response.status_code != 200:
                return False, []
            data = response.json()
            models = [m.get("name", "") for m in data.get("models", []) if m.get("name")]
            return True, models
    except Exception:
        return False, []


def resolve_model(requested: str | None, available: list[str]) -> str:
    if requested:
        return requested
    if not available:
        return settings.ollama_model

    preferred = settings.ollama_model
    for name in available:
        if name == preferred or name.startswith(f"{preferred}:"):
            return name
    return available[0]


async def generate_intel_report(
    target: str,
    target_type: TargetType,
    results: list[CollectorResult],
    model: str | None = None,
) -> tuple[str, str]:
    """Return (report_text, engine_used). engine_used is 'ollama' or raises."""
    available, models = await check_ollama_health()
    if not available:
        raise RuntimeError(
            "Ollama is not running. Install from https://ollama.com, start the app, "
            "then run: ollama pull llama3.2"
        )

    resolved_model = resolve_model(model, models)
    prompt = _build_user_prompt(target, target_type, results)

    try:
        async with httpx.AsyncClient(timeout=settings.ollama_timeout) as client:
            response = await client.post(
                f"{settings.ollama_base_url}/api/generate",
                json={
                    "model": resolved_model,
                    "system": SYSTEM_PROMPT,
                    "prompt": prompt,
                    "stream": False,
                    "options": {"temperature": 0.3},
                },
            )
    except httpx.ConnectError as exc:
        raise RuntimeError(
            "Cannot connect to Ollama at "
            f"{settings.ollama_base_url}. Install from https://ollama.com and ensure it is running."
        ) from exc
    except httpx.TimeoutException as exc:
        raise RuntimeError("Ollama timed out. Try a smaller model or increase INTELFORGE_OLLAMA_TIMEOUT.") from exc

    if response.status_code == 404:
        raise RuntimeError(
            f"Model '{resolved_model}' not found. Run: ollama pull {settings.ollama_model}"
        )
    if response.status_code != 200:
        detail = response.text
        raise RuntimeError(f"Ollama request failed ({response.status_code}): {detail}")

    data = response.json()
    report = data.get("response", "").strip()
    if not report:
        raise RuntimeError("Ollama returned an empty report")
    return report, "ollama"
