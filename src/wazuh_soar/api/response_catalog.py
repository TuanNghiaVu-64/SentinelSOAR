"""Static, server-controlled catalog of simulated SOAR response actions (Phase 4D).

Design safety principles:
- Only actions explicitly defined here may be requested or executed.
- Every action requires approval (`requires_approval=True`) for consistent
  academic governance and separation of duties.
- Risk levels, approval rules, and simulation handler names are owned strictly
  by the server and can never be overridden by API clients.
- All handlers map to pure-Python local simulation functions in
  `response_engine.py` — no shells, subprocesses, or real endpoint actions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class ResponseActionDefinition:
    """Immutable catalog entry for a predefined simulated response action."""

    action_id: str
    display_name: str
    description: str
    risk_level: str  # low | medium | high | critical
    requires_approval: bool
    required_parameters: List[str]
    optional_parameters: List[str]
    simulation_handler: str
    default_simulation_outcome: Dict[str, Any] = field(default_factory=dict)

    def to_public_dict(self) -> Dict[str, Any]:
        return {
            "action_id": self.action_id,
            "display_name": self.display_name,
            "description": self.description,
            "risk_level": self.risk_level,
            "requires_approval": self.requires_approval,
            "required_parameters": list(self.required_parameters),
            "optional_parameters": list(self.optional_parameters),
            "simulation_only": True,
            "default_simulation_outcome": dict(self.default_simulation_outcome),
        }


RESPONSE_CATALOG: Dict[str, ResponseActionDefinition] = {
    "isolate_host": ResponseActionDefinition(
        action_id="isolate_host",
        display_name="Isolate Host",
        description="Simulate isolating a host from the network to contain potential lateral movement.",
        risk_level="high",
        requires_approval=True,
        required_parameters=["hostname"],
        optional_parameters=["isolation_profile", "notes"],
        simulation_handler="simulate_isolate_host",
        default_simulation_outcome={
            "simulation": True,
            "result": "success",
            "real_endpoint_modified": False,
        },
    ),
    "disable_user": ResponseActionDefinition(
        action_id="disable_user",
        display_name="Disable User Account",
        description="Simulate disabling a potentially compromised user account.",
        risk_level="high",
        requires_approval=True,
        required_parameters=["username"],
        optional_parameters=["domain", "notes"],
        simulation_handler="simulate_disable_user",
        default_simulation_outcome={
            "simulation": True,
            "result": "success",
            "real_endpoint_modified": False,
        },
    ),
    "terminate_process": ResponseActionDefinition(
        action_id="terminate_process",
        display_name="Terminate Process",
        description="Simulate terminating a suspicious process on an endpoint.",
        risk_level="high",
        requires_approval=True,
        required_parameters=["hostname", "process_image"],
        optional_parameters=["process_id", "notes"],
        simulation_handler="simulate_terminate_process",
        default_simulation_outcome={
            "simulation": True,
            "result": "success",
            "real_endpoint_modified": False,
        },
    ),
    "quarantine_file": ResponseActionDefinition(
        action_id="quarantine_file",
        display_name="Quarantine File",
        description="Simulate quarantining a suspicious file or memory dump artifact.",
        risk_level="medium",
        requires_approval=True,
        required_parameters=["hostname", "file_path"],
        optional_parameters=["sha256", "notes"],
        simulation_handler="simulate_quarantine_file",
        default_simulation_outcome={
            "simulation": True,
            "result": "success",
            "real_endpoint_modified": False,
        },
    ),
    "block_ip": ResponseActionDefinition(
        action_id="block_ip",
        display_name="Block IP Address",
        description="Simulate blocking a suspicious IP address at the perimeter firewall.",
        risk_level="medium",
        requires_approval=True,
        required_parameters=["ip_address"],
        optional_parameters=["direction", "duration_minutes", "notes"],
        simulation_handler="simulate_block_ip",
        default_simulation_outcome={
            "simulation": True,
            "result": "success",
            "real_endpoint_modified": False,
        },
    ),
    "collect_forensics": ResponseActionDefinition(
        action_id="collect_forensics",
        display_name="Collect Forensic Evidence",
        description="Simulate collecting additional volatile or host forensic artifacts (no real files collected).",
        risk_level="low",
        requires_approval=True,
        required_parameters=["hostname"],
        optional_parameters=["artifacts", "notes"],
        simulation_handler="simulate_collect_forensics",
        default_simulation_outcome={
            "simulation": True,
            "result": "success",
            "real_endpoint_modified": False,
        },
    ),
}


def get_action_definition(action_id: str) -> Optional[ResponseActionDefinition]:
    """Return the predefined catalog entry for `action_id`, or None if unsupported."""
    return RESPONSE_CATALOG.get(action_id)


def list_action_definitions() -> List[ResponseActionDefinition]:
    """Return all predefined response actions in stable catalog order."""
    return list(RESPONSE_CATALOG.values())
