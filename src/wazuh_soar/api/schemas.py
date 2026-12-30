"""Pydantic v2 request and response schemas for Phase 4A endpoints."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


class AlertStatus(str, Enum):
    """Allowed analyst triage statuses for a stored Wazuh alert."""

    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    INVESTIGATING = "investigating"
    CLOSED = "closed"


class DatabaseHealth(BaseModel):
    status: str
    path_name: str
    alerts_count: Optional[int] = None
    schema_version: Optional[int] = None
    error: Optional[str] = None


class IndexerHealth(BaseModel):
    status: str  # ok | unconfigured | unreachable | auth_error | tls_error | error
    configured: bool
    cluster_name: Optional[str] = None
    version: Optional[str] = None
    alert_index: Optional[str] = None
    tls_verified: Optional[bool] = None
    error: Optional[str] = None


class HealthResponse(BaseModel):
    status: str  # ok | degraded
    service: str = "wazuh-soar-api"
    version: str = "0.7.0-e4"
    timestamp: str
    database: DatabaseHealth
    indexer: IndexerHealth


class AlertStatusHistoryItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    alert_identity: str
    previous_status: Optional[str] = None
    new_status: str
    changed_by: str
    reason: Optional[str] = None
    changed_at: str


class AlertSummary(BaseModel):
    """Normalized alert record returned by list endpoints (omits raw JSON)."""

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
    agent_id: Optional[str] = None
    agent_name: Optional[str] = None
    agent_ip: Optional[str] = None
    event_timestamp: Optional[str] = None
    ingestion_timestamp: Optional[str] = None
    indexed_timestamp: Optional[str] = None
    source_computer: Optional[str] = None
    event_id: Optional[str] = None
    event_record_id: Optional[str] = None
    channel: Optional[str] = None
    provider_name: Optional[str] = None
    source_image: Optional[str] = None
    target_image: Optional[str] = None
    granted_access: Optional[str] = None
    decoder_name: Optional[str] = None
    run_id: Optional[str] = None
    source_mode: Optional[str] = None
    source_ref_id: Optional[str] = None
    event_fingerprint: Optional[str] = None
    first_seen_at: str
    last_seen_at: str
    status: AlertStatus


class AlertDetail(AlertSummary):
    """Complete normalized alert plus untouched raw Wazuh evidence and audit history."""

    raw_alert: Dict[str, Any]
    status_history: List[AlertStatusHistoryItem] = Field(default_factory=list)


class AlertListResponse(BaseModel):
    items: List[AlertSummary]
    total: int
    limit: int
    offset: int


class AlertStatusUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: AlertStatus
    analyst: str = Field(default="local-analyst", min_length=1, max_length=100)
    reason: Optional[str] = Field(default=None, max_length=500)

    @field_validator("analyst")
    @classmethod
    def _strip_analyst(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("analyst must not be blank")
        return cleaned

    @field_validator("reason")
    @classmethod
    def _strip_reason(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned if cleaned else None


class AlertSyncRequest(BaseModel):
    """Optional overrides for a controlled Wazuh Indexer sync."""

    model_config = ConfigDict(extra="forbid")

    rule_groups: Optional[List[str]] = None
    rule_ids: Optional[List[str]] = None
    min_level: Optional[int] = Field(default=None, ge=0, le=16)
    max_level: Optional[int] = Field(default=None, ge=0, le=16)
    agent_name: Optional[str] = Field(default=None, max_length=128)
    mitre_techniques: Optional[List[str]] = None
    page_size: Optional[int] = Field(default=None, ge=1, le=1000)
    overlap_seconds: Optional[int] = Field(default=None, ge=0, le=86400)
    checkpoint_name: Optional[str] = Field(default=None, min_length=1, max_length=128)


class AlertSyncResponse(BaseModel):
    checkpoint_name: str
    rule_groups_applied: List[str]
    window_start: Optional[str] = None
    window_end: Optional[str] = None
    pages_fetched: int
    fetched_count: int
    inserted_count: int
    duplicate_count: int
    previous_checkpoint_ts: Optional[str] = None
    new_checkpoint_ts: Optional[str] = None
    total_alerts_in_db: int


def validate_iso_timestamp_param(value: Optional[str], field_name: str) -> Optional[str]:
    """Validate optional ISO-8601 query timestamp without rewriting caller precision."""
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    probe = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
    # Python 3.14 handles up to microseconds; trim extra fractional digits solely for validation.
    if "." in probe:
        head, tail = probe.split(".", 1)
        tz_idx = -1
        for sep in ("+", "-"):
            idx = tail.find(sep)
            if idx != -1:
                tz_idx = idx
                break
        if tz_idx != -1:
            frac, tz = tail[:tz_idx], tail[tz_idx:]
            probe = f"{head}.{frac[:6]}{tz}"
        else:
            probe = f"{head}.{tail[:6]}"
    try:
        datetime.fromisoformat(probe)
    except ValueError as exc:
        raise ValueError(f"Invalid ISO-8601 timestamp for {field_name}: {value!r}") from exc
    return cleaned
