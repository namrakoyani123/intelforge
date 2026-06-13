"""IntelForge FastAPI application."""

from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from backend import database as db
from backend.ai.ollama import check_ollama_health
from backend.config import settings
from backend.deps.session import get_session_id
from backend.models.schemas import (
    AIReportRequest,
    HealthResponse,
    InvestigationCreate,
    InvestigationResponse,
    InvestigationsListResponse,
)
from backend.services import investigation as investigation_service

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


@asynccontextmanager
async def lifespan(app: FastAPI):
    await db.init_db()
    yield


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Ethical OSINT intelligence suite with offline AI analysis",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")


@app.get("/")
async def root():
    return FileResponse(FRONTEND_DIR / "index.html")


@app.get("/api/health", response_model=HealthResponse)
async def health():
    available, models = await check_ollama_health()
    return HealthResponse(
        status="ok",
        version=settings.app_version,
        ollama_available=available,
        ollama_models=models,
    )


@app.post("/api/investigate", response_model=InvestigationResponse)
async def create_investigation(
    payload: InvestigationCreate,
    session_id: str = Depends(get_session_id),
):
    return await investigation_service.create_and_run_investigation(
        target=payload.target.strip(),
        target_type=payload.target_type,
        session_id=session_id,
    )


@app.get("/api/investigations", response_model=InvestigationsListResponse)
async def list_investigations(
    limit: int = 100,
    offset: int = 0,
    session_id: str = Depends(get_session_id),
):
    total, items = await investigation_service.list_investigation_summaries(
        session_id, limit, offset
    )
    return InvestigationsListResponse(total=total, items=items)


@app.delete("/api/investigations/{investigation_id}")
async def delete_investigation(
    investigation_id: int,
    session_id: str = Depends(get_session_id),
):
    deleted = await investigation_service.delete_investigation(investigation_id, session_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return {"deleted": True, "id": investigation_id}


@app.get("/api/investigations/{investigation_id}", response_model=InvestigationResponse)
async def get_investigation(
    investigation_id: int,
    session_id: str = Depends(get_session_id),
):
    result = await investigation_service.get_investigation(investigation_id, session_id)
    if not result:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return result


@app.get("/api/investigations/{investigation_id}/report/export")
async def export_report(
    investigation_id: int,
    session_id: str = Depends(get_session_id),
):
    content = await investigation_service.export_report_markdown(investigation_id, session_id)
    if not content:
        raise HTTPException(status_code=404, detail="Report not found — generate a report first")
    return PlainTextResponse(
        content,
        media_type="text/markdown",
        headers={
            "Content-Disposition": f'attachment; filename="intelforge-report-{investigation_id}.md"'
        },
    )


@app.post(
    "/api/investigations/{investigation_id}/report",
    response_model=InvestigationResponse,
)
async def generate_report(
    investigation_id: int,
    payload: AIReportRequest | None = None,
    session_id: str = Depends(get_session_id),
):
    try:
        return await investigation_service.generate_ai_report(
            investigation_id,
            session_id,
            model=payload.model if payload else None,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=503,
            detail="Ollama connection failed. Install from https://ollama.com and run: ollama pull llama3.2",
        ) from exc
