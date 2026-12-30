"""Authenticated Phase E2 Attack Lab — Historical Replay & Run endpoints."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from ..auth import require_api_key
from ..lab_schemas import (
    DatasetDetail,
    DatasetListResponse,
    HistoricalReplayRequest,
    RunAlertsResponse,
    RunListResponse,
    RunRecord,
    ScenarioDetail,
    ScenarioListResponse,
    SyntheticSimulationRequest,
    TelemetryListResponse,
)
from ..replay_service import (
    DatasetNotFoundError,
    RunNotActiveError,
    RunNotFoundError,
    UnsupportedDatasetError,
)
from ..simulation_service import ScenarioNotFoundError

router = APIRouter(
    prefix="/api/v1/lab",
    tags=["attack_lab"],
)


@router.get("/datasets", response_model=DatasetListResponse)
def list_datasets(
    request: Request,
    _principal: str = Depends(require_api_key),
) -> DatasetListResponse:
    entries = request.app.state.replay_service.list_datasets()
    items = [
        {
            "dataset_id": e.dataset_id,
            "filename": e.filename,
            "display_name": e.display_name,
            "size_bytes": e.size_bytes,
            "format": e.format,
            "supported": e.supported,
            "unsupported_reason": e.unsupported_reason,
        }
        for e in entries
    ]
    return DatasetListResponse(items=items, total=len(items))


@router.get("/datasets/{dataset_id}", response_model=DatasetDetail)
def get_dataset(
    dataset_id: str,
    request: Request,
    _principal: str = Depends(require_api_key),
) -> DatasetDetail:
    try:
        detail = request.app.state.replay_service.inspect_dataset(dataset_id)
    except DatasetNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return DatasetDetail(**detail)


@router.post("/replays", response_model=RunRecord, status_code=status.HTTP_202_ACCEPTED)
def start_replay(
    payload: HistoricalReplayRequest,
    request: Request,
    auth_principal: str = Depends(require_api_key),
) -> RunRecord:
    svc = request.app.state.replay_service
    try:
        run = svc.start_historical_replay(payload, auth_principal=auth_principal)
    except DatasetNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except UnsupportedDatasetError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    return RunRecord(**run)


@router.get("/scenarios", response_model=ScenarioListResponse)
def list_scenarios(
    request: Request,
    _principal: str = Depends(require_api_key),
) -> ScenarioListResponse:
    scenarios = request.app.state.simulation_service.list_scenarios()
    items = [
        {
            "scenario_id": s.scenario_id,
            "name": s.name,
            "description": s.description,
            "mitre_techniques": s.mitre_techniques,
            "mitre_tactics": s.mitre_tactics,
            "event_count": len(s.event_sequence),
            "expected_detection_summary": s.expected_detection_summary,
            "synthetic_only_notice": s.synthetic_only_notice,
        }
        for s in scenarios
    ]
    return ScenarioListResponse(items=items, total=len(items))


@router.get("/scenarios/{scenario_id}", response_model=ScenarioDetail)
def get_scenario(
    scenario_id: str,
    request: Request,
    _principal: str = Depends(require_api_key),
) -> ScenarioDetail:
    try:
        s = request.app.state.simulation_service.get_scenario(scenario_id)
    except ScenarioNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return ScenarioDetail(
        scenario_id=s.scenario_id,
        name=s.name,
        description=s.description,
        objective=s.objective,
        mitre_techniques=s.mitre_techniques,
        mitre_tactics=s.mitre_tactics,
        default_user=s.default_user,
        default_tool_image=s.default_tool_image,
        default_lsass_pid=s.default_lsass_pid,
        event_count=len(s.event_sequence),
        expected_detection_summary=s.expected_detection_summary,
        synthetic_only_notice=s.synthetic_only_notice,
        event_sequence=[
            {
                "step_seq": step.step_seq,
                "event_id": step.event_id,
                "event_type": step.event_type,
                "description": step.description,
                "expected_rule_id": step.expected_rule_id,
                "expected_rule_level": step.expected_rule_level,
                "expected_mitre_ids": step.expected_mitre_ids,
            }
            for step in s.event_sequence
        ],
    )


@router.post("/simulations", response_model=RunRecord, status_code=status.HTTP_202_ACCEPTED)
def start_simulation(
    payload: SyntheticSimulationRequest,
    request: Request,
    auth_principal: str = Depends(require_api_key),
) -> RunRecord:
    svc = request.app.state.simulation_service
    try:
        run = svc.start_simulation(payload, auth_principal=auth_principal)
    except ScenarioNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return RunRecord(**run)


@router.post("/runs/{run_id}/stop", response_model=RunRecord)
def stop_run(
    run_id: str,
    request: Request,
    _principal: str = Depends(require_api_key),
) -> RunRecord:
    existing = request.app.state.run_repository.get_run(run_id)
    if existing is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Run not found: {run_id}",
        )
    svc = (
        request.app.state.simulation_service
        if existing["run_type"] == "synthetic_simulation"
        else request.app.state.replay_service
    )
    try:
        run = svc.stop_run(run_id)
    except RunNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except RunNotActiveError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return RunRecord(**run)


@router.get("/runs", response_model=RunListResponse)
def list_runs(
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    run_type: Optional[str] = Query(default=None, min_length=1, max_length=32),
    run_status: Optional[str] = Query(default=None, alias="status", min_length=1, max_length=32),
    source_ref_id: Optional[str] = Query(default=None, min_length=1, max_length=128),
    _principal: str = Depends(require_api_key),
) -> RunListResponse:
    items, total = request.app.state.run_repository.list_runs(
        limit=limit,
        offset=offset,
        run_type=run_type,
        status=run_status,
        source_ref_id=source_ref_id,
    )
    return RunListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get("/runs/{run_id}", response_model=RunRecord)
def get_run(
    run_id: str,
    request: Request,
    _principal: str = Depends(require_api_key),
) -> RunRecord:
    run = request.app.state.run_repository.get_run(run_id)
    if run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Run not found: {run_id}",
        )
    return RunRecord(**run)


@router.get("/runs/{run_id}/telemetry", response_model=TelemetryListResponse)
def list_run_telemetry(
    run_id: str,
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    delivery_status: Optional[str] = Query(default=None, min_length=1, max_length=32),
    _principal: str = Depends(require_api_key),
) -> TelemetryListResponse:
    repo = request.app.state.run_repository
    if repo.get_run(run_id) is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Run not found: {run_id}",
        )
    items, total = repo.list_telemetry_paginated(
        run_id,
        limit=limit,
        offset=offset,
        delivery_status=delivery_status,
    )
    return TelemetryListResponse(
        run_id=run_id,
        items=items,
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/runs/{run_id}/alerts", response_model=RunAlertsResponse)
def list_run_alerts(
    run_id: str,
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _principal: str = Depends(require_api_key),
) -> RunAlertsResponse:
    repo = request.app.state.run_repository
    if repo.get_run(run_id) is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Run not found: {run_id}",
        )
    items, total = repo.list_alerts_for_run(run_id, limit=limit, offset=offset)
    return RunAlertsResponse(
        run_id=run_id,
        items=items,
        total=total,
        limit=limit,
        offset=offset,
    )
