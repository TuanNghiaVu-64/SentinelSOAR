"""Authenticated Phase 4B incident management and explainable correlation routes."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from ..auth import require_api_key
from ..correlation import suggest_correlations_from_db
from ..incident_repository import AlertNotFoundError, IncidentNotFoundError
from ..incident_schemas import (
    CorrelationSuggestRequest,
    CorrelationSuggestResponse,
    IncidentAlertLinkRequest,
    IncidentClassification,
    IncidentCreateRequest,
    IncidentDetail,
    IncidentLinkResult,
    IncidentListResponse,
    IncidentPriority,
    IncidentSeverity,
    IncidentStatus,
    IncidentUnlinkResponse,
    IncidentUpdateRequest,
)

router = APIRouter(
    prefix="/api/v1/incidents",
    tags=["incidents"],
    dependencies=[Depends(require_api_key)],
)


@router.post("/correlations/suggest", response_model=CorrelationSuggestResponse)
def suggest_correlations(
    request: Request,
    payload: Optional[CorrelationSuggestRequest] = None,
) -> CorrelationSuggestResponse:
    """Return explainable correlation suggestions (does NOT auto-create incidents)."""
    req = payload if payload is not None else CorrelationSuggestRequest()
    cfg = request.app.state.config
    evaluated, suggestions = suggest_correlations_from_db(
        cfg.db_path,
        time_window_seconds=req.time_window_seconds,
        min_score=req.min_score,
        include_low_severity=req.include_low_severity,
        alert_ids=req.alert_ids,
    )
    return CorrelationSuggestResponse(
        time_window_seconds=req.time_window_seconds,
        min_score=req.min_score,
        alerts_evaluated=evaluated,
        suggestions_count=len(suggestions),
        suggestions=suggestions,
    )


@router.post("", response_model=IncidentDetail, status_code=status.HTTP_201_CREATED)
def create_incident(
    payload: IncidentCreateRequest,
    request: Request,
) -> IncidentDetail:
    repo = request.app.state.incident_repository
    try:
        record = repo.create_incident(
            title=payload.title,
            description=payload.description,
            severity=payload.severity,
            priority=payload.priority,
            classification=payload.classification,
            created_by=payload.created_by,
            assigned_to=payload.assigned_to,
            alert_ids=payload.alert_ids,
            association_reason=payload.association_reason,
        )
    except AlertNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    return IncidentDetail(**record)


@router.get("", response_model=IncidentListResponse)
def list_incidents(
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    incident_status: Optional[IncidentStatus] = Query(default=None, alias="status"),
    severity: Optional[IncidentSeverity] = Query(default=None),
    priority: Optional[IncidentPriority] = Query(default=None),
    classification: Optional[IncidentClassification] = Query(default=None),
    assigned_to: Optional[str] = Query(default=None, min_length=1, max_length=100),
) -> IncidentListResponse:
    repo = request.app.state.incident_repository
    items, total = repo.list_incidents(
        limit=limit,
        offset=offset,
        status=incident_status,
        severity=severity,
        priority=priority,
        classification=classification,
        assigned_to=assigned_to,
    )
    return IncidentListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get("/{incident_id}", response_model=IncidentDetail)
def get_incident(incident_id: str, request: Request) -> IncidentDetail:
    repo = request.app.state.incident_repository
    record = repo.get_incident(incident_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident not found: {incident_id}",
        )
    return IncidentDetail(**record)


@router.patch("/{incident_id}", response_model=IncidentDetail)
def update_incident(
    incident_id: str,
    payload: IncidentUpdateRequest,
    request: Request,
) -> IncidentDetail:
    repo = request.app.state.incident_repository
    updates = payload.model_dump(exclude_unset=True)
    updated_by = updates.pop("updated_by", payload.updated_by)
    updated = repo.update_incident(
        incident_id,
        fields=updates,
        updated_by=updated_by,
    )
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident not found: {incident_id}",
        )
    return IncidentDetail(**updated)


@router.post("/{incident_id}/alerts", response_model=IncidentLinkResult)
def link_alerts_to_incident(
    incident_id: str,
    payload: IncidentAlertLinkRequest,
    request: Request,
) -> IncidentLinkResult:
    repo = request.app.state.incident_repository
    try:
        added, dups, detail = repo.add_alerts(
            incident_id,
            alert_ids=payload.alert_ids,
            added_by=payload.added_by,
            reason=payload.reason,
            correlation_rule=payload.correlation_rule,
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except AlertNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    return IncidentLinkResult(
        incident_id=incident_id,
        added_count=added,
        duplicate_count=dups,
        incident=IncidentDetail(**detail),
    )


@router.delete("/{incident_id}/alerts/{alert_id}", response_model=IncidentUnlinkResponse)
def unlink_alert_from_incident(
    incident_id: str,
    alert_id: str,
    request: Request,
    removed_by: str = Query(default="local-analyst", min_length=1, max_length=100),
    reason: Optional[str] = Query(default=None, max_length=500),
) -> IncidentUnlinkResponse:
    actor = removed_by.strip()
    if not actor:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="removed_by must not be blank.",
        )
    repo = request.app.state.incident_repository
    try:
        removed = repo.remove_alert(
            incident_id,
            alert_id,
            removed_by=actor,
            reason=reason.strip() if reason and reason.strip() else None,
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    if not removed:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert {alert_id} is not linked to incident {incident_id}",
        )
    return IncidentUnlinkResponse(
        incident_id=incident_id,
        alert_identity=alert_id,
        removed=True,
        alert_preserved=True,
    )
