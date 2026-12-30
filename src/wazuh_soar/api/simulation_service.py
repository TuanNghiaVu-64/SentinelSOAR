"""Controlled synthetic attack simulation service (Phase E3).

Generates deterministic Sysmon-shaped JSON events tagged `synthetic_simulation`
and delivers them through the shared, cross-process locked Option A
`TelemetryDeliveryService` into the Wazuh-monitored JSONL file.

Never executes OS commands, subprocesses, binaries, or endpoint actions.
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Dict, List, Optional, Set

from wazuh_soar.simulation import (
    ScenarioDefinition,
    SimulationParameters,
    generate_scenario_events,
    get_scenario,
    list_scenarios,
    validate_simulated_host,
)
from wazuh_soar.telemetry import (
    DeliveryError,
    TelemetryDeliveryService,
    generate_run_hostname,
    generate_run_id,
)

from .asset_repository import AssetRepository
from .lab_schemas import SyntheticSimulationRequest
from .replay_service import RunNotActiveError, RunNotFoundError
from .run_repository import TERMINAL_RUN_STATUSES, RunRepository


class ScenarioNotFoundError(Exception):
    """Raised when `scenario_id` is not in the static synthetic catalog."""


class SimulationService:
    """Coordinates background synthetic Sysmon simulations with run provenance."""

    def __init__(
        self,
        run_repository: RunRepository,
        *,
        ingest_jsonl_path: Path,
        delivery_service: Optional[TelemetryDeliveryService] = None,
        asset_repository: Optional[AssetRepository] = None,
    ) -> None:
        self.run_repository = run_repository
        self.delivery_service = delivery_service or TelemetryDeliveryService(ingest_jsonl_path)
        self.asset_repository = asset_repository

        self._active_guard = threading.Lock()
        self._stop_events: Dict[str, threading.Event] = {}
        self._threads: Dict[str, threading.Thread] = {}

    def list_scenarios(self) -> List[ScenarioDefinition]:
        return list_scenarios()

    def get_scenario(self, scenario_id: str) -> ScenarioDefinition:
        try:
            return get_scenario(scenario_id)
        except KeyError as exc:
            raise ScenarioNotFoundError(f"Scenario not found: {scenario_id}") from exc

    def start_simulation(
        self,
        request: SyntheticSimulationRequest,
        *,
        auth_principal: str,
    ) -> Dict[str, object]:
        scenario = self.get_scenario(request.scenario_id)
        run_id = generate_run_id()
        host = (
            validate_simulated_host(request.simulated_host)
            if request.simulated_host
            else generate_run_hostname(run_id)
        )
        user = request.simulated_user or scenario.default_user
        lsass_pid = request.lsass_pid or scenario.default_lsass_pid
        tool_image = request.tool_image or scenario.default_tool_image

        config_snapshot = {
            "scenario_id": scenario.scenario_id,
            "simulated_host": host,
            "simulated_user": user,
            "tool_image": tool_image,
            "lsass_pid": lsass_pid,
            "step_delay_seconds": request.step_delay_seconds,
            "synthetic_only": True,
            "expected_rules": [
                {
                    "step_seq": s.step_seq,
                    "event_id": s.event_id,
                    "expected_rule_id": s.expected_rule_id,
                    "expected_rule_level": s.expected_rule_level,
                    "expected_mitre_ids": s.expected_mitre_ids,
                }
                for s in scenario.event_sequence
            ],
        }

        run = self.run_repository.create_run(
            run_id=run_id,
            run_type="synthetic_simulation",
            source_ref_id=scenario.scenario_id,
            source_name=scenario.name,
            created_by=request.created_by,
            auth_principal=auth_principal,
            planned_events=len(scenario.event_sequence),
            config=config_snapshot,
            simulated_host=host,
            status="running",
        )

        params = SimulationParameters(
            run_id=run_id,
            simulated_host=host,
            simulated_user=user,
            tool_image=tool_image,
            lsass_pid=lsass_pid,
            step_delay_seconds=request.step_delay_seconds,
        )
        stop_event = threading.Event()
        thread = threading.Thread(
            target=self._run_worker,
            args=(run_id, scenario, params, stop_event, request.created_by, auth_principal),
            name=f"sim-{run_id}",
            daemon=True,
        )
        with self._active_guard:
            self._stop_events[run_id] = stop_event
            self._threads[run_id] = thread
        thread.start()
        return self.run_repository.get_run(run_id) or run

    def stop_run(self, run_id: str) -> Dict[str, object]:
        run = self.run_repository.get_run(run_id)
        if run is None:
            raise RunNotFoundError(f"Run not found: {run_id}")
        if run["status"] in TERMINAL_RUN_STATUSES:
            raise RunNotActiveError(
                f"Run {run_id} is already in terminal state '{run['status']}'."
            )
        with self._active_guard:
            ev = self._stop_events.get(run_id)
        if ev is not None:
            ev.set()
        else:
            updated = self.run_repository.finish_run(
                run_id, status="stopped", error_summary="Stopped without active worker thread."
            )
            return updated or run
        return self.run_repository.get_run(run_id) or run

    def wait_for_run(self, run_id: str, timeout: float = 15.0) -> Optional[Dict[str, object]]:
        with self._active_guard:
            thread = self._threads.get(run_id)
        if thread is not None:
            thread.join(timeout=timeout)
        return self.run_repository.get_run(run_id)

    def _run_worker(
        self,
        run_id: str,
        scenario: ScenarioDefinition,
        params: SimulationParameters,
        stop_event: threading.Event,
        actor: str = "simulator",
        auth_principal: str = "api_key_client",
    ) -> None:
        final_status = "completed"
        error_summary: Optional[str] = None
        seen_fps: Set[str] = set()
        delivered_count = 0
        failed_count = 0

        try:
            events = generate_scenario_events(scenario, params)
            self.run_repository.set_planned_events(run_id, len(events))
            if self.asset_repository is not None:
                self.asset_repository.register_from_synthetic_events(
                    run_id=run_id,
                    simulated_host=params.simulated_host,
                    simulated_user=params.simulated_user,
                    events=events,
                    actor=actor,
                    auth_principal=auth_principal,
                )

            for idx, ev in enumerate(events):
                if stop_event.is_set():
                    final_status = "stopped"
                    break
                if idx > 0 and params.step_delay_seconds > 0:
                    if stop_event.wait(timeout=params.step_delay_seconds):
                        final_status = "stopped"
                        break

                try:
                    deliv = self.delivery_service.deliver_event(
                        ev.payload,
                        seen_fingerprints=seen_fps,
                    )
                    deliv_status = deliv.status
                    deliv_err = deliv.error
                except DeliveryError as exc:
                    deliv_status = "failed"
                    deliv_err = str(exc)

                if deliv_status == "delivered":
                    delivered_count += 1
                elif deliv_status == "failed":
                    failed_count += 1

                self.run_repository.record_telemetry(
                    run_id=run_id,
                    event_seq=ev.event_seq,
                    event_fingerprint=ev.event_fingerprint,
                    event_id=ev.event_id,
                    event_timestamp=ev.event_timestamp,
                    generated_at=ev.emitted_at,
                    source_computer=ev.source_computer,
                    delivery_status=deliv_status,
                    delivery_error=deliv_err,
                    payload=ev.payload,
                )

            if final_status == "completed" and failed_count > 0:
                final_status = "partial_failure" if delivered_count > 0 else "failed"
                error_summary = f"{failed_count} event(s) failed telemetry delivery."
        except Exception:
            final_status = "failed"
            error_summary = "Synthetic simulation failed unexpectedly."
        finally:
            self.run_repository.finish_run(
                run_id, status=final_status, error_summary=error_summary
            )
            with self._active_guard:
                self._stop_events.pop(run_id, None)
                self._threads.pop(run_id, None)
