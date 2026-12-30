"""Pydantic v2 schemas for Phase E2 Historical Replay Engine API (`/api/v1/lab/*`)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .schemas import AlertSummary


def _strip_required(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must not be blank")
    return cleaned


class DatasetSummary(BaseModel):
    dataset_id: str
    filename: str
    display_name: str
    size_bytes: int
    format: str
    supported: bool
    unsupported_reason: Optional[str] = None


class DatasetDetail(DatasetSummary):
    sha256: Optional[str] = None
    event_count: Optional[int] = None
    malformed_count: Optional[int] = None
    event_id_distribution: Dict[str, int] = Field(default_factory=dict)
    earliest_event_time: Optional[str] = None
    latest_event_time: Optional[str] = None


class DatasetListResponse(BaseModel):
    items: List[DatasetSummary]
    total: int


class HistoricalReplayRequest(BaseModel):
    """Parameters for starting a controlled, read-only historical dataset replay."""

    model_config = ConfigDict(extra="forbid")

    dataset_id: str = Field(min_length=1, max_length=128)
    created_by: str = Field(min_length=1, max_length=100)
    speed: float = Field(default=0.0, ge=0.0, le=10000.0)
    max_delay_seconds: float = Field(default=1.0, ge=0.0, le=10.0)
    limit: int = Field(default=10, ge=1, le=10000)
    offset: int = Field(default=0, ge=0)
    event_ids: Optional[List[str]] = None
    only_lsass_target: bool = False
    sort_chronological: bool = True
    skip_duplicates: bool = True

    @field_validator("dataset_id", "created_by")
    @classmethod
    def _val_req(cls, v: str, info) -> str:
        return _strip_required(v, info.field_name)

    @field_validator("event_ids")
    @classmethod
    def _val_eids(cls, v: Optional[List[str]]) -> Optional[List[str]]:
        if v is None:
            return None
        cleaned = [item.strip() for item in v if item and item.strip()]
        return cleaned if cleaned else None


class RunRecord(BaseModel):
    run_id: str
    run_type: str
    source_ref_id: str
    source_name: str
    simulated_host: Optional[str] = None
    config: Dict[str, Any] = Field(default_factory=dict)
    status: str
    created_by: str
    auth_principal: str
    planned_events: int
    generated_events: int
    delivered_events: int
    skipped_duplicates: int
    failed_events: int
    linked_alerts_count: int = 0
    error_summary: Optional[str] = None
    started_at: str
    ended_at: Optional[str] = None
    updated_at: str


class RunListResponse(BaseModel):
    items: List[RunRecord]
    total: int
    limit: int
    offset: int


class TelemetryRecord(BaseModel):
    telemetry_id: str
    run_id: str
    event_seq: int
    event_fingerprint: str
    event_id: Optional[str] = None
    event_timestamp: Optional[str] = None
    generated_at: str
    source_computer: Optional[str] = None
    delivery_status: str
    delivery_error: Optional[str] = None
    payload: Dict[str, Any]


class TelemetryListResponse(BaseModel):
    run_id: str
    items: List[TelemetryRecord]
    total: int
    limit: int
    offset: int


class RunAlertsResponse(BaseModel):
    run_id: str
    items: List[AlertSummary]
    total: int
    limit: int
    offset: int


# ---------- Phase E3: Synthetic Attack Simulation Schemas ----------


class ScenarioStepSchema(BaseModel):
    step_seq: int
    event_id: str
    event_type: str
    description: str
    expected_rule_id: str
    expected_rule_level: int
    expected_mitre_ids: List[str] = Field(default_factory=list)


class ScenarioSummary(BaseModel):
    scenario_id: str
    name: str
    description: str
    mitre_techniques: List[str] = Field(default_factory=list)
    mitre_tactics: List[str] = Field(default_factory=list)
    event_count: int
    expected_detection_summary: str
    synthetic_only_notice: str


class ScenarioDetail(ScenarioSummary):
    objective: str
    default_user: str
    default_tool_image: str
    default_lsass_pid: int
    event_sequence: List[ScenarioStepSchema] = Field(default_factory=list)


class ScenarioListResponse(BaseModel):
    items: List[ScenarioSummary]
    total: int


class SyntheticSimulationRequest(BaseModel):
    """Parameters for launching a controlled synthetic Sysmon simulation."""

    model_config = ConfigDict(extra="forbid")

    scenario_id: str = Field(min_length=1, max_length=128)
    created_by: str = Field(min_length=1, max_length=100)
    simulated_host: Optional[str] = Field(default=None, max_length=128)
    simulated_user: Optional[str] = Field(default=None, max_length=128)
    tool_image: Optional[str] = Field(default=None, max_length=260)
    lsass_pid: Optional[int] = Field(default=None, ge=4, le=65535)
    step_delay_seconds: float = Field(default=0.0, ge=0.0, le=5.0)

    @field_validator("scenario_id", "created_by")
    @classmethod
    def _val_sim_req(cls, v: str, info) -> str:
        return _strip_required(v, info.field_name)

    @field_validator("simulated_host")
    @classmethod
    def _val_sim_host(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        if not cleaned:
            return None
        from wazuh_soar.simulation.generator import validate_simulated_host

        return validate_simulated_host(cleaned)

    @field_validator("simulated_user", "tool_image")
    @classmethod
    def _val_safe_text(cls, v: Optional[str], info) -> Optional[str]:
        if v is None:
            return None
        cleaned = v.strip()
        if not cleaned:
            return None
        if any(ch in cleaned for ch in ("\r", "\n", "\x00", '"')):
            raise ValueError(f"{info.field_name} contains disallowed control or quote characters")
        return cleaned
