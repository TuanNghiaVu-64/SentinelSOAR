"""Authenticated Phase E4 Simulated Asset Inventory endpoints (`/api/v1/assets`)."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from ..asset_repository import AssetNotFoundError, DuplicateAssetError
from ..asset_schemas import (
    AssetCreateRequest,
    AssetDetail,
    AssetListResponse,
    AssetStatus,
    AssetType,
)
from ..auth import require_api_key

router = APIRouter(
    prefix="/api/v1/assets",
    tags=["assets"],
)


@router.get("", response_model=AssetListResponse)
def list_assets(
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    asset_type: Optional[AssetType] = Query(default=None),
    asset_status: Optional[AssetStatus] = Query(default=None, alias="status"),
    run_id: Optional[str] = Query(default=None, min_length=1, max_length=64),
    search: Optional[str] = Query(default=None, min_length=1, max_length=128),
    _principal: str = Depends(require_api_key),
) -> AssetListResponse:
    items, total = request.app.state.asset_repository.list_assets(
        limit=limit,
        offset=offset,
        asset_type=asset_type.value if asset_type else None,
        status=asset_status.value if asset_status else None,
        run_id=run_id,
        search=search,
    )
    return AssetListResponse(items=items, total=total, limit=limit, offset=offset)


@router.post("", response_model=AssetDetail, status_code=status.HTTP_201_CREATED)
def create_asset(
    payload: AssetCreateRequest,
    request: Request,
    auth_principal: str = Depends(require_api_key),
) -> AssetDetail:
    repo = request.app.state.asset_repository
    try:
        record = repo.create_asset(
            asset_type=payload.asset_type.value,
            asset_key=payload.asset_key,
            display_name=payload.display_name,
            run_id=payload.run_id,
            host_asset_id=payload.host_asset_id,
            attributes=payload.attributes,
            created_by=payload.created_by,
            auth_principal=auth_principal,
        )
    except DuplicateAssetError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except AssetNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return AssetDetail(**record)


@router.get("/{asset_id}", response_model=AssetDetail)
def get_asset(
    asset_id: str,
    request: Request,
    _principal: str = Depends(require_api_key),
) -> AssetDetail:
    try:
        record = request.app.state.asset_repository.get_asset(asset_id)
    except AssetNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return AssetDetail(**record)
