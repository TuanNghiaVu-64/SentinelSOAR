"""Authenticated Phase 4C Investigation Workspace routes.

Endpoints (all require X-API-Key):
- Notes: POST/GET/GET-one/PATCH/DELETE(soft-delete) under /notes
- Findings: POST/GET/PATCH under /findings
- Timeline: GET /timeline
- Evidence: GET /evidence
- Audit: GET /audit (read-only, append-only)
"""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from ..auth import require_api_key
from ..incident_repository import IncidentNotFoundError
from ..investigation_repository import (
    FindingNotFoundError,
    NoteDeletedError,
    NoteNotFoundError,
)
from ..investigation_schemas import (
    AuditLogResponse,
    ConfidenceLevel,
    EvidenceListResponse,
    FindingCreateRequest,
    FindingListResponse,
    FindingRecord,
    FindingType,
    FindingUpdateRequest,
    NoteCreateRequest,
    NoteDetail,
    NoteListResponse,
    NoteUpdateRequest,
    TimelineResponse,
)

router = APIRouter(
    prefix="/api/v1/incidents/{incident_id}",
    tags=["investigation"],
    dependencies=[Depends(require_api_key)],
)


# --- Notes ---


@router.post("/notes", response_model=NoteDetail, status_code=status.HTTP_201_CREATED)
def create_note(
    incident_id: str,
    payload: NoteCreateRequest,
    request: Request,
) -> NoteDetail:
    repo = request.app.state.investigation_repository
    try:
        record = repo.create_note(
            incident_id,
            author=payload.author,
            content=payload.content,
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return NoteDetail(**record)


@router.get("/notes", response_model=NoteListResponse)
def list_notes(
    incident_id: str,
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    include_deleted: bool = Query(default=False),
) -> NoteListResponse:
    repo = request.app.state.investigation_repository
    try:
        items, total = repo.list_notes(
            incident_id,
            limit=limit,
            offset=offset,
            include_deleted=include_deleted,
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return NoteListResponse(
        incident_id=incident_id,
        items=items,
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/notes/{note_id}", response_model=NoteDetail)
def get_note(
    incident_id: str,
    note_id: str,
    request: Request,
) -> NoteDetail:
    repo = request.app.state.investigation_repository
    try:
        record = repo.get_note(incident_id, note_id)
    except (IncidentNotFoundError, NoteNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return NoteDetail(**record)


@router.patch("/notes/{note_id}", response_model=NoteDetail)
def update_note(
    incident_id: str,
    note_id: str,
    payload: NoteUpdateRequest,
    request: Request,
) -> NoteDetail:
    repo = request.app.state.investigation_repository
    try:
        record = repo.update_note(
            incident_id,
            note_id,
            editor=payload.editor,
            content=payload.content,
        )
    except (IncidentNotFoundError, NoteNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except NoteDeletedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return NoteDetail(**record)


@router.delete("/notes/{note_id}", response_model=NoteDetail)
def soft_delete_note(
    incident_id: str,
    note_id: str,
    request: Request,
    deleted_by: str = Query(default="local-analyst", min_length=1, max_length=100),
) -> NoteDetail:
    actor = deleted_by.strip()
    if not actor:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="deleted_by must not be blank.",
        )
    repo = request.app.state.investigation_repository
    try:
        record = repo.soft_delete_note(incident_id, note_id, deleted_by=actor)
    except (IncidentNotFoundError, NoteNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except NoteDeletedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return NoteDetail(**record)


# --- Findings ---


@router.post("/findings", response_model=FindingRecord, status_code=status.HTTP_201_CREATED)
def create_finding(
    incident_id: str,
    payload: FindingCreateRequest,
    request: Request,
) -> FindingRecord:
    repo = request.app.state.investigation_repository
    try:
        record = repo.create_finding(
            incident_id,
            analyst=payload.analyst,
            finding_type=payload.finding_type,
            title=payload.title,
            description=payload.description,
            confidence=payload.confidence,
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return FindingRecord(**record)


@router.get("/findings", response_model=FindingListResponse)
def list_findings(
    incident_id: str,
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    finding_type: Optional[FindingType] = Query(default=None),
    confidence: Optional[ConfidenceLevel] = Query(default=None),
) -> FindingListResponse:
    repo = request.app.state.investigation_repository
    try:
        items, total = repo.list_findings(
            incident_id,
            limit=limit,
            offset=offset,
            finding_type=finding_type,
            confidence=confidence,
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return FindingListResponse(
        incident_id=incident_id,
        items=items,
        total=total,
        limit=limit,
        offset=offset,
    )


@router.patch("/findings/{finding_id}", response_model=FindingRecord)
def update_finding(
    incident_id: str,
    finding_id: str,
    payload: FindingUpdateRequest,
    request: Request,
) -> FindingRecord:
    repo = request.app.state.investigation_repository
    updates = payload.model_dump(exclude_unset=True)
    updated_by = updates.pop("updated_by")
    try:
        record = repo.update_finding(
            incident_id,
            finding_id,
            updated_by=updated_by,
            fields=updates,
        )
    except (IncidentNotFoundError, FindingNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return FindingRecord(**record)


# --- Timeline ---


@router.get("/timeline", response_model=TimelineResponse)
def get_timeline(
    incident_id: str,
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    include_security_events: bool = Query(default=True),
    event_type: Optional[str] = Query(default=None, min_length=1, max_length=64),
) -> TimelineResponse:
    repo = request.app.state.investigation_repository
    try:
        items, total = repo.get_timeline(
            incident_id,
            limit=limit,
            offset=offset,
            include_security_events=include_security_events,
            event_type=event_type,
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return TimelineResponse(
        incident_id=incident_id,
        items=items,
        total=total,
        limit=limit,
        offset=offset,
    )


# --- Evidence Viewer ---


@router.get("/evidence", response_model=EvidenceListResponse)
def get_evidence(
    incident_id: str,
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> EvidenceListResponse:
    repo = request.app.state.investigation_repository
    try:
        items, total = repo.get_evidence(incident_id, limit=limit, offset=offset)
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return EvidenceListResponse(
        incident_id=incident_id,
        items=items,
        total=total,
        limit=limit,
        offset=offset,
    )


# --- Append-Only Audit Log ---


@router.get("/audit", response_model=AuditLogResponse)
def list_audit_log(
    incident_id: str,
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    action: Optional[str] = Query(default=None, min_length=1, max_length=64),
) -> AuditLogResponse:
    repo = request.app.state.investigation_repository
    try:
        items, total = repo.list_audit_log(
            incident_id,
            limit=limit,
            offset=offset,
            action=action,
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return AuditLogResponse(
        incident_id=incident_id,
        items=items,
        total=total,
        limit=limit,
        offset=offset,
    )
