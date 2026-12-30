"""Pydantic v2 schemas for Phase E4 Simulated Asset Inventory (`/api/v1/assets/*`)."""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


class AssetType(str, Enum):
    HOST = "host"
    USER = "user"
    PROCESS = "process"
    FILE = "file"
    IP = "ip"


class AssetStatus(str, Enum):
    ACTIVE = "active"
    ISOLATED = "isolated"
    DISABLED = "disabled"
    TERMINATED = "terminated"
    QUARANTINED = "quarantined"
    BLOCKED = "blocked"
    FORENSICS_COLLECTED = "forensics_collected"


def _strip_required(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must not be blank")
    return cleaned


class AssetCreateRequest(BaseModel):
    """Create a simulated asset manually (for testing workflows without a run)."""

    model_config = ConfigDict(extra="forbid")

    asset_type: AssetType
    asset_key: str = Field(min_length=1, max_length=255)
    display_name: str = Field(min_length=1, max_length=255)
    run_id: Optional[str] = Field(default=None, min_length=1, max_length=64)
    host_asset_id: Optional[str] = Field(default=None, min_length=1, max_length=64)
    attributes: Dict[str, Any] = Field(default_factory=dict)
    created_by: str = Field(default="analyst", min_length=1, max_length=100)

    @field_validator("asset_key", "display_name", "created_by")
    @classmethod
    def _val_req(cls, v: str, info) -> str:
        return _strip_required(v, info.field_name)


class AssetEventRecord(BaseModel):
    event_id: int
    asset_id: str
    response_id: Optional[str] = None
    run_id: Optional[str] = None
    previous_status: Optional[str] = None
    new_status: str
    action_type: str
    actor: str
    auth_principal: str
    details: Any = None
    occurred_at: str


class AssetSummary(BaseModel):
    asset_id: str
    asset_type: AssetType
    asset_key: str
    scope_key: str
    display_name: str
    run_id: Optional[str] = None
    host_asset_id: Optional[str] = None
    status: AssetStatus
    attributes: Dict[str, Any] = Field(default_factory=dict)
    is_simulated: bool = True
    created_at: str
    updated_at: str


class AssetDetail(AssetSummary):
    events: List[AssetEventRecord] = Field(default_factory=list)


class AssetListResponse(BaseModel):
    items: List[AssetSummary]
    total: int
    limit: int
    offset: int
