"""Pydantic v2 schemas for Phase 4D simulated response orchestration."""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class ResponseStatus(str, Enum):
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    CANCELLED = "cancelled"
    EXECUTING = "executing"
    COMPLETED = "completed"
    FAILED = "failed"


class ApprovalDecision(str, Enum):
    APPROVED = "approved"
    REJECTED = "rejected"


def _strip_required(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must not be blank")
    return cleaned


def _strip_optional(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    cleaned = value.strip()
    return cleaned if cleaned else None


# --- Action Catalog ---


class ResponseActionCatalogItem(BaseModel):
    action_id: str
    display_name: str
    description: str
    risk_level: str
    requires_approval: bool
    required_parameters: List[str]
    optional_parameters: List[str]
    simulation_only: bool = True
    default_simulation_outcome: Dict[str, Any] = Field(default_factory=dict)


class ResponseActionCatalogResponse(BaseModel):
    items: List[ResponseActionCatalogItem]
    total: int
    simulation_only: bool = True


# --- Requests & Workflow Actions ---


class ResponseRequestCreate(BaseModel):
    """Client cannot supply status, risk_level, approver, handler, or execution results."""

    model_config = ConfigDict(extra="forbid")

    action_id: str = Field(min_length=1, max_length=64)
    incident_id: Optional[str] = Field(default=None, min_length=1, max_length=64)
    alert_identity: Optional[str] = Field(default=None, min_length=1, max_length=255)
    target_asset_id: Optional[str] = Field(default=None, min_length=1, max_length=64)
    run_id: Optional[str] = Field(default=None, min_length=1, max_length=64)
    parameters: Dict[str, Any] = Field(default_factory=dict)
    requested_by: str = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=1, max_length=1000)

    @field_validator("action_id", "requested_by", "reason")
    @classmethod
    def _val_req(cls, v: str, info) -> str:
        return _strip_required(v, info.field_name)

    @field_validator("incident_id", "alert_identity", "target_asset_id", "run_id")
    @classmethod
    def _val_opt(cls, v: Optional[str]) -> Optional[str]:
        return _strip_optional(v)

    @model_validator(mode="after")
    def _require_target(self) -> "ResponseRequestCreate":
        if not self.incident_id and not self.alert_identity:
            raise ValueError("At least one of incident_id or alert_identity is required.")
        return self


class ResponseApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approver: str = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=1, max_length=1000)

    @field_validator("approver", "reason")
    @classmethod
    def _val_req(cls, v: str, info) -> str:
        return _strip_required(v, info.field_name)


class ResponseCancelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cancelled_by: str = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=1, max_length=1000)

    @field_validator("cancelled_by", "reason")
    @classmethod
    def _val_req(cls, v: str, info) -> str:
        return _strip_required(v, info.field_name)


class ResponseExecuteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    executed_by: str = Field(default="soar-simulator", min_length=1, max_length=100)

    @field_validator("executed_by")
    @classmethod
    def _val_exec_by(cls, v: str) -> str:
        return _strip_required(v, "executed_by")


# --- Responses ---


class ResponseHistoryItem(BaseModel):
    history_id: int
    response_id: str
    previous_status: Optional[str] = None
    new_status: str
    actor: str
    auth_principal: str
    reason: Optional[str] = None
    details: Any = None
    occurred_at: str


class ResponseApprovalRecord(BaseModel):
    approval_id: int
    response_id: str
    decision: ApprovalDecision
    approver: str
    auth_principal: str
    reason: str
    decided_at: str


class ResponseActionSummary(BaseModel):
    response_id: str
    incident_id: Optional[str] = None
    alert_identity: Optional[str] = None
    target_asset_id: Optional[str] = None
    run_id: Optional[str] = None
    action_id: str
    action_name: str
    risk_level: str
    parameters: Dict[str, Any] = Field(default_factory=dict)
    status: ResponseStatus
    requested_by: str
    requested_auth_principal: str
    requested_at: str
    request_reason: str
    approved_by: Optional[str] = None
    approved_auth_principal: Optional[str] = None
    approved_at: Optional[str] = None
    rejected_by: Optional[str] = None
    rejected_auth_principal: Optional[str] = None
    rejected_at: Optional[str] = None
    rejection_reason: Optional[str] = None
    cancelled_by: Optional[str] = None
    cancelled_auth_principal: Optional[str] = None
    cancelled_at: Optional[str] = None
    cancellation_reason: Optional[str] = None
    executed_by: Optional[str] = None
    executed_auth_principal: Optional[str] = None
    executed_at: Optional[str] = None
    completed_at: Optional[str] = None
    simulation_result: Optional[Dict[str, Any]] = None
    error_message: Optional[str] = None
    created_at: str
    updated_at: str


class ResponseActionDetail(ResponseActionSummary):
    history: List[ResponseHistoryItem] = Field(default_factory=list)
    approvals: List[ResponseApprovalRecord] = Field(default_factory=list)


class ResponseActionListResponse(BaseModel):
    items: List[ResponseActionSummary]
    total: int
    limit: int
    offset: int
