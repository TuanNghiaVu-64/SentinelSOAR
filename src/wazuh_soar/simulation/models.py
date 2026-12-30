"""Typed dataclasses for Phase E3 Synthetic Attack Simulation scenarios."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional


@dataclass(frozen=True)
class ScenarioStepSpec:
    """Metadata describing one synthetic Sysmon event emitted by a scenario."""

    step_seq: int
    event_id: str
    event_type: str
    description: str
    expected_rule_id: str
    expected_rule_level: int
    expected_mitre_ids: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class ScenarioDefinition:
    """Static, safe definition of a synthetic attack simulation scenario."""

    scenario_id: str
    name: str
    description: str
    objective: str
    mitre_techniques: List[str]
    mitre_tactics: List[str]
    default_user: str
    default_tool_image: str
    default_lsass_pid: int
    expected_detection_summary: str
    event_sequence: List[ScenarioStepSpec]
    synthetic_only_notice: str = (
        "Generates synthetic Sysmon-shaped JSON telemetry only. "
        "No real OS commands, processes, files, or endpoint attacks are executed."
    )


@dataclass(frozen=True)
class SimulationParameters:
    """Validated runtime customization parameters for a simulation run."""

    run_id: str
    simulated_host: str
    simulated_user: str
    tool_image: Optional[str] = None
    lsass_pid: Optional[int] = None
    step_delay_seconds: float = 0.0
    base_time_utc: Optional[datetime] = None


@dataclass(frozen=True)
class GeneratedEvent:
    """One synthetic Sysmon-shaped event ready for locked Option A delivery."""

    event_seq: int
    event_id: str
    event_timestamp: str
    emitted_at: str
    source_computer: str
    event_fingerprint: str
    payload: Dict[str, object]
