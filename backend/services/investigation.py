"""Investigation orchestration service."""

from __future__ import annotations

import json
import time

from backend import database as db
from backend.ai.local_report import generate_local_report
from backend.ai.ollama import check_ollama_health, generate_intel_report
from backend.collectors import run_investigation_collectors
from backend.models.schemas import (
    CollectorResult,
    InvestigationResponse,
    InvestigationSummary,
    TargetType,
)
from backend.services.risk import build_risk_summary
from backend.utils.logging import logger


def _parse_results(raw: str) -> list[CollectorResult]:
    try:
        items = json.loads(raw or "[]")
        return [CollectorResult(**item) for item in items]
    except Exception:
        return []


def _total_scan_duration(results: list[CollectorResult]) -> float | None:
    durations = [
        r.data.get("duration_seconds")
        for r in results
        if r.data.get("duration_seconds") is not None
    ]
    return round(sum(durations), 2) if durations else None


def _to_response(record: dict) -> InvestigationResponse:
    results = _parse_results(record["results_json"])
    return InvestigationResponse(
        id=record["id"],
        target=record["target"],
        target_type=TargetType(record["target_type"]),
        status=record["status"],
        results=results,
        ai_report=record.get("ai_report"),
        report_engine=record.get("report_engine"),
        risk_summary=build_risk_summary(results),
        scan_duration_seconds=record.get("scan_duration_seconds") or _total_scan_duration(results),
        created_at=record["created_at"],
        updated_at=record["updated_at"],
    )


async def create_and_run_investigation(
    target: str,
    target_type: TargetType,
    session_id: str,
) -> InvestigationResponse:
    investigation_id = await db.create_investigation(target, target_type.value, session_id)
    started = time.perf_counter()
    logger.info(
        "Investigation started id=%s session=%s target=%s type=%s",
        investigation_id,
        session_id[:8],
        target,
        target_type.value,
    )

    try:
        results = await run_investigation_collectors(target, target_type)
        duration = round(time.perf_counter() - started, 2)
        await db.update_investigation(
            investigation_id,
            status="completed",
            results=[r.model_dump() for r in results],
            scan_duration_seconds=duration,
        )
        logger.info("Investigation completed id=%s duration=%ss", investigation_id, duration)
    except Exception as exc:
        logger.exception("Investigation failed id=%s", investigation_id)
        await db.update_investigation(investigation_id, status="failed")
        record = await db.get_investigation(investigation_id, session_id)
        if record:
            record["results_json"] = json.dumps(
                [
                    CollectorResult(
                        collector="system",
                        status="error",
                        error=str(exc),
                    ).model_dump()
                ]
            )
            return _to_response(record)
        raise

    record = await db.get_investigation(investigation_id, session_id)
    if not record:
        raise RuntimeError("Investigation record missing after creation")
    return _to_response(record)


async def get_investigation(investigation_id: int, session_id: str) -> InvestigationResponse | None:
    record = await db.get_investigation(investigation_id, session_id)
    return _to_response(record) if record else None


async def list_investigation_summaries(
    session_id: str,
    limit: int = 100,
    offset: int = 0,
) -> tuple[int, list[InvestigationSummary]]:
    total = await db.count_investigations(session_id)
    rows = await db.list_investigations(session_id, limit, offset)
    items = [
        InvestigationSummary(
            id=row["id"],
            target=row["target"],
            target_type=TargetType(row["target_type"]),
            status=row["status"],
            has_ai_report=bool(row.get("ai_report")),
            created_at=row["created_at"],
        )
        for row in rows
    ]
    return total, items


async def delete_investigation(investigation_id: int, session_id: str) -> bool:
    return await db.delete_investigation(investigation_id, session_id)


async def generate_ai_report(
    investigation_id: int,
    session_id: str,
    model: str | None = None,
) -> InvestigationResponse:
    record = await db.get_investigation(investigation_id, session_id)
    if not record:
        raise ValueError("Investigation not found")

    results = _parse_results(record["results_json"])
    target_type = TargetType(record["target_type"])
    target = record["target"]

    ollama_ok, _ = await check_ollama_health()
    engine = "local"
    if ollama_ok:
        try:
            report, _engine = await generate_intel_report(
                target=target,
                target_type=target_type,
                results=results,
                model=model,
            )
            engine = "ollama"
        except RuntimeError:
            report = generate_local_report(target, target_type, results)
    else:
        report = generate_local_report(target, target_type, results)

    await db.update_investigation(
        investigation_id,
        ai_report=report,
        report_engine=engine,
    )
    logger.info("Report generated id=%s engine=%s", investigation_id, engine)
    updated = await db.get_investigation(investigation_id, session_id)
    if not updated:
        raise RuntimeError("Investigation record missing after AI report")
    return _to_response(updated)


async def export_report_markdown(investigation_id: int, session_id: str) -> str | None:
    record = await db.get_investigation(investigation_id, session_id)
    if not record or not record.get("ai_report"):
        return None
    header = (
        f"# IntelForge Intelligence Report\n\n"
        f"**Target:** {record['target']}  \n"
        f"**Type:** {record['target_type']}  \n"
        f"**Engine:** {record.get('report_engine', 'unknown')}  \n"
        f"**Generated:** {record['updated_at']}  \n\n---\n\n"
    )
    return header + record["ai_report"]
