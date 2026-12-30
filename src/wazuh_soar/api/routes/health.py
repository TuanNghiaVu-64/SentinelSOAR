"""Health check endpoint (public, never leaks credentials or internal secrets)."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from fastapi import APIRouter, Request

from ..database import get_schema_version
from ..schemas import DatabaseHealth, HealthResponse

router = APIRouter(prefix="/api/v1", tags=["health"])


@router.get("/health", response_model=HealthResponse)
def get_health(request: Request) -> HealthResponse:
    cfg = request.app.state.config
    repo = request.app.state.alert_repository
    service = request.app.state.alert_service

    try:
        count = repo.count_all()
        schema_ver = get_schema_version(cfg.db_path)
        db_health = DatabaseHealth(
            status="ok",
            path_name=cfg.db_path.name,
            alerts_count=count,
            schema_version=schema_ver,
        )
    except sqlite3.Error as exc:
        db_health = DatabaseHealth(
            status="error",
            path_name=cfg.db_path.name,
            error=f"Database error: {exc}",
        )

    idx_health = service.check_indexer_health()
    overall = "ok" if db_health.status == "ok" else "degraded"

    return HealthResponse(
        status=overall,
        version=request.app.version,
        timestamp=datetime.now(timezone.utc).isoformat(),
        database=db_health,
        indexer=idx_health,
    )
