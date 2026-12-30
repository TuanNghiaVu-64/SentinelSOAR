"""Pydantic v2 schemas for Phase 4C Investigation Workspace endpoints."""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


class FindingType(str, Enum):
    """Structured analyst finding categories (hypotheses are never auto-confirmed)."""

    OBSERVATION = "observation"
    HYPOTHESIS = "hypothesis"
    CONFIRMED_EVIDENCE = "confirmed_evidence"
    BENIGN_EXPLANATION = "benign_explanation"
    CONCLUSION = "conclusion"


class ConfidenceLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class NoteChangeType(str, Enum):
    CREATED = "created"
    UPDATED = "updated"
    SOFT_DELETED = "soft_deleted"


class TimelineSourceCategory(str, Enum):
    SECURITY_EVENT = "security_event"
    ANALYST_ACTION = "analyst_action"
    RESPONSE_ACTION = "response_action"  # Reserved for Phase 4D playbooks


def _strip_required(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must not be blank")
    return cleaned


# --- Investigation Notes ---


class NoteCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    author: str = Field(min_length=1, max_length=100)
    content: str = Field(min_length=1, max_length=8000)

    @field_validator("author")
    @classmethod
    def _val_author(cls, v: str) -> str:
        return _strip_required(v, "author")

    @field_validator("content")
    @classmethod
    def _val_content(cls, v: str) -> str:
        return _strip_required(v, "content")


class NoteUpdateRequest(BaseModel):
    """Updates note content while preserving original `author` attribution."""

    model_config = ConfigDict(extra="forbid")

    editor: str = Field(min_length=1, max_length=100)
    content: str = Field(min_length=1, max_length=8000)

    @field_validator("editor")
    @classmethod
    def _val_editor(cls, v: str) -> str:
        return _strip_required(v, "editor")

    @field_validator("content")
    @classmethod
    def _val_content(cls, v: str) -> str:
        return _strip_required(v, "content")


class NoteHistoryItem(BaseModel):
    history_id: int
    note_id: str
    incident_id: str
    version: int
    previous_content: Optional[str] = None
    new_content: str
    edited_by: str
    change_type: NoteChangeType
    changed_at: str


class NoteSummary(BaseModel):
    note_id: str
    incident_id: str
    author: str
    content: str
    is_deleted: bool = False
    deleted_at: Optional[str] = None
    deleted_by: Optional[str] = None
    created_at: str
    updated_at: str
    revision_count: int = 1


class NoteDetail(NoteSummary):
    history: List[NoteHistoryItem] = Field(default_factory=list)


class NoteListResponse(BaseModel):
    incident_id: str
    items: List[NoteSummary]
    total: int
    limit: int
    offset: int


# --- Investigation Findings ---


class FindingCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    analyst: str = Field(min_length=1, max_length=100)
    finding_type: FindingType
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=8000)
    confidence: ConfidenceLevel

    @field_validator("analyst")
    @classmethod
    def _val_analyst(cls, v: str) -> str:
        return _strip_required(v, "analyst")

    @field_validator("title")
    @classmethod
    def _val_title(cls, v: str) -> str:
        return _strip_required(v, "title")

    @field_validator("description")
    @classmethod
    def _val_desc(cls, v: str) -> str:
        return _strip_required(v, "description")


class FindingUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    updated_by: str = Field(min_length=1, max_length=100)
    finding_type: Optional[FindingType] = None
    title: Optional[str] = Field(default=None, min_length=1, max_length=200)
    description: Optional[str] = Field(default=None, min_length=1, max_length=8000)
    confidence: Optional[ConfidenceLevel] = None

    @field_validator("updated_by")
    @classmethod
    def _val_updated_by(cls, v: str) -> str:
        return _strip_required(v, "updated_by")

    @field_validator("title")
    @classmethod
    def _val_title(cls, v: Optional[str]) -> Optional[str]:
        return _strip_required(v, "title") if v is not None else None

    @field_validator("description")
    @classmethod
    def _val_desc(cls, v: Optional[str]) -> Optional[str]:
        return _strip_required(v, "description") if v is not None else None


class FindingRecord(BaseModel):
    finding_id: str
    incident_id: str
    analyst: str
    finding_type: FindingType
    title: str
    description: str
    confidence: ConfidenceLevel
    created_at: str
    updated_at: str


class FindingListResponse(BaseModel):
    incident_id: str
    items: List[FindingRecord]
    total: int
    limit: int
    offset: int


# --- Unified Incident Timeline ---


class TimelineEntry(BaseModel):
    event_id: str
    incident_id: str
    event_type: str
    source_category: TimelineSourceCategory
    description: str
    actor: str
    event_timestamp: str
    metadata: Dict[str, Any] = Field(default_factory=dict)


class TimelineResponse(BaseModel):
    incident_id: str
    items: List[TimelineEntry]
    total: int
    limit: int
    offset: int


# --- Evidence Viewer ---


class EvidenceAgentInfo(BaseModel):
    agent_id: Optional[str] = None
    agent_name: Optional[str] = None
    agent_ip: Optional[str] = None


class EvidenceTimestamps(BaseModel):
    original_event_timestamp: Optional[str] = None
    wazuh_ingestion_timestamp: Optional[str] = None
    wazuh_indexed_timestamp: Optional[str] = None
    first_seen_at: str
    last_seen_at: str


class EvidenceEventInfo(BaseModel):
    event_id: Optional[str] = None
    event_record_id: Optional[str] = None
    channel: Optional[str] = None
    provider_name: Optional[str] = None
    decoder_name: Optional[str] = None


class EvidenceProcessInfo(BaseModel):
    source_image: Optional[str] = None
    target_image: Optional[str] = None
    granted_access: Optional[str] = None
    command_line: Optional[str] = None
    parent_image: Optional[str] = None
    parent_command_line: Optional[str] = None
    user_account: Optional[str] = None
    source_process_guid: Optional[str] = None
    target_process_guid: Optional[str] = None
    call_trace: Optional[str] = None


class EvidenceAssociation(BaseModel):
    added_at: str
    added_by: str
    reason: str
    correlation_rule: Optional[str] = None


class EvidenceItem(BaseModel):
    alert_identity: str
    index_name: str
    doc_id: str
    rule_id: Optional[str] = None
    rule_description: Optional[str] = None
    rule_level: Optional[int] = None
    rule_groups: List[str] = Field(default_factory=list)
    mitre_ids: List[str] = Field(default_factory=list)
    mitre_tactics: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    source_computer: Optional[str] = None
    agent: EvidenceAgentInfo
    timestamps: EvidenceTimestamps
    event: EvidenceEventInfo
    process: EvidenceProcessInfo
    alert_status: str
    association: EvidenceAssociation
    raw_alert: Dict[str, Any]


class EvidenceListResponse(BaseModel):
    incident_id: str
    items: List[EvidenceItem]
    total: int
    limit: int
    offset: int


# --- Append-Only Incident Audit Log ---


class AuditLogEntry(BaseModel):
    audit_id: int
    incident_id: str
    action: str
    actor: str
    entity_type: Optional[str] = None
    entity_id: Optional[str] = None
    previous_value: Any = None
    new_value: Any = None
    description: str
    occurred_at: str


class AuditLogResponse(BaseModel):
    incident_id: str
    items: List[AuditLogEntry]
    total: int
    limit: int
    offset: int
