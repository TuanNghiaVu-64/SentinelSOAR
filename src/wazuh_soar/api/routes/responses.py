"""Authenticated Phase 4D simulated response orchestration routes.

All endpoints require `X-API-Key` authentication and capture the backend
`auth_principal` separately from caller-supplied (simulated) analyst names.
"""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from ..asset_repository import AssetTypeMismatchError
from ..auth import require_api_key
from ..response_catalog import list_action_definitions
from ..response_engine import SimulationValidationError
from ..response_repository import (
    InvalidTransitionError,
    ResponseNotFoundError,
    SelfApprovalError,
    TargetNotFoundError,
    UnknownActionError,
)
from ..response_schemas import (
    ResponseActionCatalogResponse,
    ResponseActionDetail,
    ResponseActionListResponse,
    ResponseApprovalRequest,
    ResponseCancelRequest,
    ResponseExecuteRequest,
    ResponseRequestCreate,
    ResponseStatus,
)

router = APIRouter(
    prefix="/api/v1/response",
    tags=["response"],
)


@router.get("/actions", response_model=ResponseActionCatalogResponse)
def list_catalog_actions(
    _principal: str = Depends(require_api_key),
) -> ResponseActionCatalogResponse:
    items = [entry.to_public_dict() for entry in list_action_definitions()]
    return ResponseActionCatalogResponse(items=items, total=len(items), simulation_only=True)


@router.post(
    "/requests",
    response_model=ResponseActionDetail,
    status_code=status.HTTP_201_CREATED,
)
def create_response_request(
    payload: ResponseRequestCreate,
    request: Request,
    auth_principal: str = Depends(require_api_key),
) -> ResponseActionDetail:
    repo = request.app.state.response_repository
    try:
        record = repo.create_request(
            action_id=payload.action_id,
            incident_id=payload.incident_id,
            alert_identity=payload.alert_identity,
            target_asset_id=payload.target_asset_id,
            run_id=payload.run_id,
            parameters=payload.parameters,
            requested_by=payload.requested_by,
            auth_principal=auth_principal,
            reason=payload.reason,
        )
    except (UnknownActionError, SimulationValidationError, AssetTypeMismatchError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    except TargetNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return ResponseActionDetail(**record)


@router.get("/requests", response_model=ResponseActionListResponse)
def list_response_requests(
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    response_status: Optional[ResponseStatus] = Query(default=None, alias="status"),
    action_id: Optional[str] = Query(default=None, min_length=1, max_length=64),
    incident_id: Optional[str] = Query(default=None, min_length=1, max_length=64),
    alert_identity: Optional[str] = Query(default=None, min_length=1, max_length=255),
    target_asset_id: Optional[str] = Query(default=None, min_length=1, max_length=64),
    run_id: Optional[str] = Query(default=None, min_length=1, max_length=64),
    _principal: str = Depends(require_api_key),
) -> ResponseActionListResponse:
    repo = request.app.state.response_repository
    items, total = repo.list_requests(
        limit=limit,
        offset=offset,
        status=response_status,
        action_id=action_id,
        incident_id=incident_id,
        alert_identity=alert_identity,
        target_asset_id=target_asset_id,
        run_id=run_id,
    )
    return ResponseActionListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get("/requests/{response_id}", response_model=ResponseActionDetail)
def get_response_request(
    response_id: str,
    request: Request,
    _principal: str = Depends(require_api_key),
) -> ResponseActionDetail:
    repo = request.app.state.response_repository
    try:
        record = repo.get_request(response_id)
    except ResponseNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return ResponseActionDetail(**record)


@router.post("/requests/{response_id}/approve", response_model=ResponseActionDetail)
def approve_response_request(
    response_id: str,
    payload: ResponseApprovalRequest,
    request: Request,
    auth_principal: str = Depends(require_api_key),
) -> ResponseActionDetail:
    repo = request.app.state.response_repository
    try:
        record = repo.approve_request(
            response_id,
            approver=payload.approver,
            auth_principal=auth_principal,
            reason=payload.reason,
        )
    except ResponseNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except (SelfApprovalError, InvalidTransitionError) as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return ResponseActionDetail(**record)


@router.post("/requests/{response_id}/reject", response_model=ResponseActionDetail)
def reject_response_request(
    response_id: str,
    payload: ResponseApprovalRequest,
    request: Request,
    auth_principal: str = Depends(require_api_key),
) -> ResponseActionDetail:
    repo = request.app.state.response_repository
    try:
        record = repo.reject_request(
            response_id,
            approver=payload.approver,
            auth_principal=auth_principal,
            reason=payload.reason,
        )
    except ResponseNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except InvalidTransitionError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return ResponseActionDetail(**record)


@router.post("/requests/{response_id}/cancel", response_model=ResponseActionDetail)
def cancel_response_request(
    response_id: str,
    payload: ResponseCancelRequest,
    request: Request,
    auth_principal: str = Depends(require_api_key),
) -> ResponseActionDetail:
    repo = request.app.state.response_repository
    try:
        record = repo.cancel_request(
            response_id,
            cancelled_by=payload.cancelled_by,
            auth_principal=auth_principal,
            reason=payload.reason,
        )
    except ResponseNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except InvalidTransitionError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return ResponseActionDetail(**record)


@router.post("/requests/{response_id}/execute", response_model=ResponseActionDetail)
def execute_response_request(
    response_id: str,
    request: Request,
    payload: Optional[ResponseExecuteRequest] = None,
    auth_principal: str = Depends(require_api_key),
) -> ResponseActionDetail:
    req = payload if payload is not None else ResponseExecuteRequest()
    repo = request.app.state.response_repository
    try:
        record = repo.execute_request(
            response_id,
            executed_by=req.executed_by,
            auth_principal=auth_principal,
        )
    except ResponseNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except InvalidTransitionError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return ResponseActionDetail(**record)
