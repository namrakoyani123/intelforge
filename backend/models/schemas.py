"""Pydantic schemas for IntelForge API."""

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class TargetType(str, Enum):
    DOMAIN = "domain"
    USERNAME = "username"
    EMAIL = "email"
    LOCATION = "location"
    WEB_SCAN = "web_scan"


class InvestigationCreate(BaseModel):
    target: str = Field(..., min_length=1, max_length=255)
    target_type: TargetType


class CollectorResult(BaseModel):
    collector: str
    status: str
    data: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class InvestigationResponse(BaseModel):
    id: int
    target: str
    target_type: TargetType
    status: str
    results: list[CollectorResult]
    ai_report: str | None = None
    report_engine: str | None = None
    risk_summary: dict[str, Any] | None = None
    scan_duration_seconds: float | None = None
    created_at: datetime
    updated_at: datetime


class InvestigationSummary(BaseModel):
    id: int
    target: str
    target_type: TargetType
    status: str
    has_ai_report: bool
    created_at: datetime


class InvestigationsListResponse(BaseModel):
    total: int
    items: list[InvestigationSummary]


class AIReportRequest(BaseModel):
    model: str | None = None


class HealthResponse(BaseModel):
    status: str
    version: str
    ollama_available: bool
    ollama_models: list[str] = Field(default_factory=list)
