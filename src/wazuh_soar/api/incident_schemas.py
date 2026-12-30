"""Pydantic v2 schemas for Phase 4B incident management and explainable correlation."""

from __future__ import annotations

from enum import Enum
from typing import List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


class IncidentSeverity(str, Enum):
    """Technical impact/risk level of the security event (distinct from priority)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IncidentPriority(str, Enum):
    """Operational urgency / triage order (distinct from severity)."""

    P1 = "p1"
    P2 = "p2"
    P3 = "p3"
    P4 = "p4"


class IncidentStatus(str, Enum):
    NEW = "new"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    CLOSED = "closed"


class IncidentClassification(str, Enum):
    """Analyst verdict; defaults to unclassified (never auto-confirmed)."""

    UNCLASSIFIED = "unclassified"
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    BENIGN_POSITIVE = "benign_positive"
    SUSPICIOUS = "suspicious"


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


class IncidentCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=200)
    description: Optional[str] = Field(default=None, max_length=4000)
    severity: IncidentSeverity = IncidentSeverity.MEDIUM
    priority: IncidentPriority = IncidentPriority.P3
    classification: IncidentClassification = IncidentClassification.UNCLASSIFIED
    created_by: str = Field(default="local-analyst", min_length=1, max_length=100)
    assigned_to: Optional[str] = Field(default=None, max_length=100)
    alert_ids: List[str] = Field(default_factory=list)
    association_reason: str = Field(
        default="Initial manual association during incident creation",
        min_length=1,
        max_length=500,
    )

    @field_validator("title")
    @classmethod
    def _val_title(cls, v: str) -> str:
        return _strip_required(v, "title")

    @field_validator("created_by")
    @classmethod
    def _val_created_by(cls, v: str) -> str:
        return _strip_required(v, "created_by")

    @field_validator("description", "assigned_to")
    @classmethod
    def _val_opt(cls, v: Optional[str]) -> Optional[str]:
        return _strip_optional(v)

    @field_validator("association_reason")
    @classmethod
    def _val_reason(cls, v: str) -> str:
        return _strip_required(v, "association_reason")


class IncidentUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: Optional[str] = Field(default=None, min_length=1, max_length=200)
    description: Optional[str] = Field(default=None, max_length=4000)
    severity: Optional[IncidentSeverity] = None
    priority: Optional[IncidentPriority] = None
    status: Optional[IncidentStatus] = None
    classification: Optional[IncidentClassification] = None
    assigned_to: Optional[str] = Field(default=None, max_length=100)
    updated_by: str = Field(default="local-analyst", min_length=1, max_length=100)

    @field_validator("title")
    @classmethod
    def _val_title(cls, v: Optional[str]) -> Optional[str]:
        return _strip_required(v, "title") if v is not None else None

    @field_validator("updated_by")
    @classmethod
    def _val_updated_by(cls, v: str) -> str:
        return _strip_required(v, "updated_by")

    @field_validator("description", "assigned_to")
    @classmethod
    def _val_opt(cls, v: Optional[str]) -> Optional[str]:
        return _strip_optional(v)


class IncidentAlertLinkRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert_ids: List[str] = Field(min_length=1)
    added_by: str = Field(default="local-analyst", min_length=1, max_length=100)
    reason: str = Field(min_length=1, max_length=500)
    correlation_rule: Optional[str] = Field(default=None, max_length=120)

    @field_validator("added_by")
    @classmethod
    def _val_added_by(cls, v: str) -> str:
        return _strip_required(v, "added_by")

    @field_validator("reason")
    @classmethod
    def _val_reason(cls, v: str) -> str:
        return _strip_required(v, "reason")

    @field_validator("correlation_rule")
    @classmethod
    def _val_corr(cls, v: Optional[str]) -> Optional[str]:
        return _strip_optional(v)


class IncidentAlertItem(BaseModel):
    alert_identity: str
    rule_id: Optional[str] = None
    rule_description: Optional[str] = None
    rule_level: Optional[int] = None
    mitre_ids: List[str] = Field(default_factory=list)
    agent_name: Optional[str] = None
    source_computer: Optional[str] = None
    event_id: Optional[str] = None
    event_record_id: Optional[str] = None
    event_timestamp: Optional[str] = None
    indexed_timestamp: Optional[str] = None
    alert_status: str
    added_at: str
    added_by: str
    reason: str
    correlation_rule: Optional[str] = None


class IncidentSummary(BaseModel):
    incident_id: str
    title: str
    description: Optional[str] = None
    severity: IncidentSeverity
    priority: IncidentPriority
    status: IncidentStatus
    classification: IncidentClassification
    created_at: str
    updated_at: str
    created_by: str
    assigned_to: Optional[str] = None
    resolved_at: Optional[str] = None
    alert_count: int = 0


class IncidentDetail(IncidentSummary):
    alerts: List[IncidentAlertItem] = Field(default_factory=list)


class IncidentListResponse(BaseModel):
    items: List[IncidentSummary]
    total: int
    limit: int
    offset: int


class IncidentLinkResult(BaseModel):
    incident_id: str
    added_count: int
    duplicate_count: int
    incident: IncidentDetail


class IncidentUnlinkResponse(BaseModel):
    incident_id: str
    alert_identity: str
    removed: bool
    alert_preserved: bool = True


class CorrelationSuggestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    time_window_seconds: int = Field(default=300, ge=1, le=86400)
    min_score: int = Field(default=3, ge=1, le=20)
    include_low_severity: bool = False
    alert_ids: Optional[List[str]] = None


class CorrelationEvidence(BaseModel):
    criterion: str
    weight: int
    detail: str


class CorrelationPairExplanation(BaseModel):
    alert_a: str
    alert_b: str
    score: int
    time_delta_seconds: Optional[float] = None
    evidence: List[CorrelationEvidence]


class CorrelationSuggestion(BaseModel):
    """Explainable correlation proposal for analyst review (NOT an auto-confirmed attack)."""

    suggestion_id: str
    suggested_title: str
    source_computer: Optional[str] = None
    event_time_start: Optional[str] = None
    event_time_end: Optional[str] = None
    mitre_ids: List[str] = Field(default_factory=list)
    alert_ids: List[str]
    matched_criteria: List[str]
    explanation: str
    pair_evidence: List[CorrelationPairExplanation]
    auto_created_incident: bool = False
    analyst_review_required: bool = True


class CorrelationSuggestResponse(BaseModel):
    time_window_seconds: int
    min_score: int
    alerts_evaluated: int
    suggestions_count: int
    suggestions: List[CorrelationSuggestion]
