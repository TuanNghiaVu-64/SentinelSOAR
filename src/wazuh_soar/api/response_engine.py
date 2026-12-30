"""Deterministic, pure-Python local simulation engine for Phase 4D responses.

ABSOLUTE SAFETY GUARANTEE:
- NO `subprocess`, `os.system`, PowerShell, CMD, Bash, or script execution.
- NO network sockets, Wazuh Active Response calls, or remote agent commands.
- NO filesystem modifications, account changes, firewall edits, or process kills.
- Every output explicitly declares `simulation: true` and `real_endpoint_modified: false`.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Callable, Dict

from .response_catalog import ResponseActionDefinition, get_action_definition


class SimulationValidationError(ValueError):
    """Raised when an action ID or parameter set fails server-side validation."""


class SimulationExecutionError(RuntimeError):
    """Raised when a simulation handler cannot complete deterministically."""


_FORBIDDEN_PARAM_KEYS = frozenset(
    {
        "command",
        "cmd",
        "script",
        "powershell",
        "bash",
        "shell",
        "exec",
        "eval",
        "code",
        "handler",
        "simulation_handler",
        "risk_level",
        "requires_approval",
        "status",
    }
)


def _require_non_empty_str(params: Dict[str, Any], key: str) -> str:
    val = params.get(key)
    if not isinstance(val, str) or not val.strip():
        raise SimulationValidationError(f"Parameter '{key}' must be a non-empty string.")
    return val.strip()


def validate_action_parameters(
    definition: ResponseActionDefinition,
    parameters: Dict[str, Any],
) -> Dict[str, Any]:
    """Validate and normalize parameters against the static action catalog."""
    if not isinstance(parameters, dict):
        raise SimulationValidationError("parameters must be a JSON object.")

    allowed = set(definition.required_parameters) | set(definition.optional_parameters)
    cleaned: Dict[str, Any] = {}

    for key in parameters:
        lower = str(key).strip().lower()
        if lower in _FORBIDDEN_PARAM_KEYS:
            raise SimulationValidationError(
                f"Parameter '{key}' is forbidden for safety reasons."
            )
        if key not in allowed:
            raise SimulationValidationError(
                f"Unknown parameter '{key}' for action '{definition.action_id}'. "
                f"Allowed: {sorted(allowed)}."
            )

    for req in definition.required_parameters:
        cleaned[req] = _require_non_empty_str(parameters, req)

    if definition.action_id == "block_ip":
        try:
            parsed_ip = ipaddress.ip_address(cleaned["ip_address"])
        except ValueError as exc:
            raise SimulationValidationError(
                f"Invalid IP address for block_ip: {cleaned['ip_address']!r}"
            ) from exc
        cleaned["ip_address"] = str(parsed_ip)

    for opt in definition.optional_parameters:
        if opt not in parameters or parameters[opt] is None:
            continue
        val = parameters[opt]
        if opt == "process_id":
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                raise SimulationValidationError("Parameter 'process_id' must be a positive integer.")
            cleaned[opt] = val
        elif opt == "duration_minutes":
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0 or val > 525600:
                raise SimulationValidationError(
                    "Parameter 'duration_minutes' must be an integer between 1 and 525600."
                )
            cleaned[opt] = val
        elif opt == "artifacts":
            if not isinstance(val, list) or not all(
                isinstance(item, str) and item.strip() for item in val
            ):
                raise SimulationValidationError(
                    "Parameter 'artifacts' must be a list of non-empty strings."
                )
            cleaned[opt] = [item.strip() for item in val]
        else:
            if not isinstance(val, str):
                raise SimulationValidationError(f"Parameter '{opt}' must be a string.")
            trimmed = val.strip()
            if trimmed:
                cleaned[opt] = trimmed

    return cleaned


def _simulate_isolate_host(params: Dict[str, Any]) -> Dict[str, Any]:
    target = params["hostname"]
    return {
        "simulation": True,
        "action": "isolate_host",
        "target": target,
        "result": "success",
        "message": "Host isolation simulated successfully.",
        "real_endpoint_modified": False,
    }


def _simulate_disable_user(params: Dict[str, Any]) -> Dict[str, Any]:
    domain = params.get("domain")
    target = f"{domain}\\{params['username']}" if domain else params["username"]
    return {
        "simulation": True,
        "action": "disable_user",
        "target": target,
        "result": "success",
        "message": "Account disablement simulated successfully.",
        "real_endpoint_modified": False,
    }


def _simulate_terminate_process(params: Dict[str, Any]) -> Dict[str, Any]:
    target = f"{params['hostname']}:{params['process_image']}"
    if "process_id" in params:
        target = f"{target} (PID {params['process_id']})"
    return {
        "simulation": True,
        "action": "terminate_process",
        "target": target,
        "result": "success",
        "message": "Process termination simulated successfully. No process was killed.",
        "real_endpoint_modified": False,
    }


def _simulate_quarantine_file(params: Dict[str, Any]) -> Dict[str, Any]:
    target = f"{params['hostname']}:{params['file_path']}"
    return {
        "simulation": True,
        "action": "quarantine_file",
        "target": target,
        "result": "success",
        "message": "File quarantine simulated successfully. No file was moved or deleted.",
        "real_endpoint_modified": False,
    }


def _simulate_block_ip(params: Dict[str, Any]) -> Dict[str, Any]:
    target = params["ip_address"]
    return {
        "simulation": True,
        "action": "block_ip",
        "target": target,
        "result": "success",
        "message": "IP block simulated successfully. No firewall rule was modified.",
        "real_endpoint_modified": False,
    }


def _simulate_collect_forensics(params: Dict[str, Any]) -> Dict[str, Any]:
    target = params["hostname"]
    return {
        "simulation": True,
        "action": "collect_forensics",
        "target": target,
        "result": "success",
        "message": "Forensic collection simulated. No actual files were collected.",
        "real_endpoint_modified": False,
    }


_SIMULATION_HANDLERS: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]] = {
    "simulate_isolate_host": _simulate_isolate_host,
    "simulate_disable_user": _simulate_disable_user,
    "simulate_terminate_process": _simulate_terminate_process,
    "simulate_quarantine_file": _simulate_quarantine_file,
    "simulate_block_ip": _simulate_block_ip,
    "simulate_collect_forensics": _simulate_collect_forensics,
}


def execute_simulation(action_id: str, parameters: Dict[str, Any]) -> Dict[str, Any]:
    """Execute a predefined local simulation handler safely and deterministically."""
    definition = get_action_definition(action_id)
    if definition is None:
        raise SimulationValidationError(f"Unsupported response action: {action_id!r}")

    validated = validate_action_parameters(definition, parameters)
    handler = _SIMULATION_HANDLERS.get(definition.simulation_handler)
    if handler is None:
        raise SimulationExecutionError(
            f"No simulation handler registered for {definition.simulation_handler!r}."
        )

    result = handler(validated)
    # Enforce safety invariants even if a handler is mocked/extended later.
    result["simulation"] = True
    result["real_endpoint_modified"] = False
    return result
