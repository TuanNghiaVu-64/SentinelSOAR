"""Authenticated alert management and controlled Wazuh Indexer sync endpoints."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from wazuh_soar.integration.models import (
    IndexerAuthError,
    IndexerConnectionError,
    IndexerError,
    IndexerTimeoutError,
    IndexerTLSError,
)

from ..auth import require_api_key
from ..schemas import (
    AlertDetail,
    AlertListResponse,
    AlertStatus,
    AlertStatusUpdateRequest,
    AlertSyncRequest,
    AlertSyncResponse,
    validate_iso_timestamp_param,
)

router = APIRouter(
    prefix="/api/v1/alerts",
    tags=["alerts"],
    dependencies=[Depends(require_api_key)],
)


@router.get("", response_model=AlertListResponse)
def list_alerts(
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    min_level: Optional[int] = Query(default=None, ge=0, le=16),
    max_level: Optional[int] = Query(default=None, ge=0, le=16),
    rule_id: Optional[str] = Query(default=None, min_length=1, max_length=32),
    rule_group: Optional[str] = Query(default=None, min_length=1, max_length=128),
    agent_name: Optional[str] = Query(default=None, min_length=1, max_length=128),
    source_computer: Optional[str] = Query(default=None, min_length=1, max_length=255),
    alert_status: Optional[AlertStatus] = Query(default=None, alias="status"),
    mitre_id: Optional[str] = Query(default=None, min_length=1, max_length=32),
    event_from: Optional[str] = Query(default=None),
    event_to: Optional[str] = Query(default=None),
    indexed_from: Optional[str] = Query(default=None),
    indexed_to: Optional[str] = Query(default=None),
    run_id: Optional[str] = Query(default=None, min_length=1, max_length=64),
    source_mode: Optional[str] = Query(default=None, min_length=1, max_length=32),
) -> AlertListResponse:
    if min_level is not None and max_level is not None and min_level > max_level:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="min_level cannot be greater than max_level.",
        )
    try:
        ev_from = validate_iso_timestamp_param(event_from, "event_from")
        ev_to = validate_iso_timestamp_param(event_to, "event_to")
        idx_from = validate_iso_timestamp_param(indexed_from, "indexed_from")
        idx_to = validate_iso_timestamp_param(indexed_to, "indexed_to")
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    repo = request.app.state.alert_repository
    items, total = repo.list_alerts(
        limit=limit,
        offset=offset,
        min_level=min_level,
        max_level=max_level,
        rule_id=rule_id,
        rule_group=rule_group,
        agent_name=agent_name,
        source_computer=source_computer,
        status=alert_status,
        mitre_id=mitre_id,
        event_from=ev_from,
        event_to=ev_to,
        indexed_from=idx_from,
        indexed_to=idx_to,
        run_id=run_id,
        source_mode=source_mode,
    )
    return AlertListResponse(items=items, total=total, limit=limit, offset=offset)


@router.post("/sync", response_model=AlertSyncResponse)
def sync_alerts(
    request: Request,
    payload: Optional[AlertSyncRequest] = None,
) -> AlertSyncResponse:
    service = request.app.state.alert_service
    sync_req = payload if payload is not None else AlertSyncRequest()
    if (
        sync_req.min_level is not None
        and sync_req.max_level is not None
        and sync_req.min_level > sync_req.max_level
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="min_level cannot be greater than max_level.",
        )

    try:
        return service.sync_alerts(sync_req)
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Wazuh Indexer integration is not configured: {exc}",
        ) from exc
    except IndexerAuthError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Wazuh Indexer authentication failed.",
        ) from exc
    except IndexerTLSError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Wazuh Indexer TLS verification failed.",
        ) from exc
    except (IndexerConnectionError, IndexerTimeoutError) as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Wazuh Indexer is unreachable or timed out.",
        ) from exc
    except IndexerError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Wazuh Indexer query failed.",
        ) from exc


@router.get("/{alert_id}", response_model=AlertDetail)
def get_alert(alert_id: str, request: Request) -> AlertDetail:
    repo = request.app.state.alert_repository
    record = repo.get_alert(alert_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert not found: {alert_id}",
        )
    return AlertDetail(**record)


@router.patch("/{alert_id}", response_model=AlertDetail)
def update_alert_status(
    alert_id: str,
    payload: AlertStatusUpdateRequest,
    request: Request,
) -> AlertDetail:
    repo = request.app.state.alert_repository
    updated = repo.update_status(
        alert_id,
        new_status=payload.status,
        changed_by=payload.analyst,
        reason=payload.reason,
    )
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert not found: {alert_id}",
        )
    return AlertDetail(**updated)
