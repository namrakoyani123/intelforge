"""SQLite database layer for IntelForge."""

import json
from datetime import datetime, timezone

import aiosqlite

from backend.config import DB_PATH


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


async def init_db() -> None:
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            """
            CREATE TABLE IF NOT EXISTS investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT,
                target TEXT NOT NULL,
                target_type TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                results_json TEXT NOT NULL DEFAULT '[]',
                ai_report TEXT,
                report_engine TEXT,
                scan_duration_seconds REAL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        for column, col_type in (
            ("report_engine", "TEXT"),
            ("scan_duration_seconds", "REAL"),
            ("session_id", "TEXT"),
        ):
            try:
                await db.execute(f"ALTER TABLE investigations ADD COLUMN {column} {col_type}")
            except Exception:
                pass
        await db.commit()


async def create_investigation(target: str, target_type: str, session_id: str) -> int:
    now = _utcnow()
    async with aiosqlite.connect(DB_PATH) as db:
        cursor = await db.execute(
            """
            INSERT INTO investigations (session_id, target, target_type, status, created_at, updated_at)
            VALUES (?, ?, ?, 'running', ?, ?)
            """,
            (session_id, target, target_type, now, now),
        )
        await db.commit()
        return cursor.lastrowid


async def update_investigation(
    investigation_id: int,
    *,
    status: str | None = None,
    results: list[dict] | None = None,
    ai_report: str | None = None,
    report_engine: str | None = None,
    scan_duration_seconds: float | None = None,
) -> None:
    fields: list[str] = ["updated_at = ?"]
    values: list = [_utcnow()]

    if status is not None:
        fields.append("status = ?")
        values.append(status)
    if results is not None:
        fields.append("results_json = ?")
        values.append(json.dumps(results))
    if ai_report is not None:
        fields.append("ai_report = ?")
        values.append(ai_report)
    if report_engine is not None:
        fields.append("report_engine = ?")
        values.append(report_engine)
    if scan_duration_seconds is not None:
        fields.append("scan_duration_seconds = ?")
        values.append(scan_duration_seconds)

    values.append(investigation_id)
    query = f"UPDATE investigations SET {', '.join(fields)} WHERE id = ?"

    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(query, values)
        await db.commit()


async def get_investigation(investigation_id: int, session_id: str) -> dict | None:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute(
            "SELECT * FROM investigations WHERE id = ? AND session_id = ?",
            (investigation_id, session_id),
        )
        row = await cursor.fetchone()
        return dict(row) if row else None


async def list_investigations(session_id: str, limit: int = 100, offset: int = 0) -> list[dict]:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute(
            """
            SELECT id, target, target_type, status, ai_report, created_at
            FROM investigations
            WHERE session_id = ?
            ORDER BY id DESC
            LIMIT ? OFFSET ?
            """,
            (session_id, limit, offset),
        )
        rows = await cursor.fetchall()
        return [dict(row) for row in rows]


async def count_investigations(session_id: str) -> int:
    async with aiosqlite.connect(DB_PATH) as db:
        cursor = await db.execute(
            "SELECT COUNT(*) FROM investigations WHERE session_id = ?",
            (session_id,),
        )
        row = await cursor.fetchone()
        return int(row[0]) if row else 0


async def delete_investigation(investigation_id: int, session_id: str) -> bool:
    async with aiosqlite.connect(DB_PATH) as db:
        cursor = await db.execute(
            "DELETE FROM investigations WHERE id = ? AND session_id = ?",
            (investigation_id, session_id),
        )
        await db.commit()
        return cursor.rowcount > 0
