"""Controlled historical replay service (Phase E2).

Reuses:
- Phase 1 `parse_xml_log_file`, `chronological_sort_key`, `is_lsass_target_event`,
  `parse_windows_timestamp_ns`, `to_wazuh_json`, and `sha256_file`.
- Phase E1 `discover_t1003_datasets`, `TelemetryDeliveryService`,
  `build_provenance_envelope`, `compute_event_fingerprint`, and `RunRepository`.

Guarantees:
- Never modifies original `attack_data` files (strictly read-only).
- Never accepts arbitrary filesystem paths from API callers (allowlisted by `dataset_id`).
- Preserves original `win.system.systemTime` and original `win.system.computer`.
- Tags every delivered event with `soar_provenance.mode = "historical_replay"`
  and `soar_provenance.synthetic = "false"`.
- Supports clean start/stop via per-run `threading.Event` and tracks exact
  delivered / skipped_duplicate / failed counters in SQLite.
"""

from __future__ import annotations

import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set

from wazuh_soar.normalizer import (
    chronological_sort_key,
    is_lsass_target_event,
    parse_windows_timestamp_ns,
    to_wazuh_json,
)
from wazuh_soar.parser import parse_xml_log_file
from wazuh_soar.replay import sha256_file
from wazuh_soar.telemetry import (
    DatasetEntry,
    DeliveryError,
    TelemetryDeliveryService,
    build_provenance_envelope,
    compute_event_fingerprint,
    discover_t1003_datasets,
)
from wazuh_soar.telemetry.datasets import DEFAULT_T1003_DIR

from .lab_schemas import HistoricalReplayRequest
from .run_repository import TERMINAL_RUN_STATUSES, RunRepository


class DatasetNotFoundError(Exception):
    """Raised when `dataset_id` is not in the read-only catalog."""


class UnsupportedDatasetError(ValueError):
    """Raised when a caller requests replay of a non-Sysmon XML dataset."""


class RunNotFoundError(Exception):
    """Raised when a requested `run_id` does not exist."""


class RunNotActiveError(Exception):
    """Raised when attempting to stop a run that is already in a terminal state."""


class ReplayService:
    """Coordinates background historical dataset replays with provenance tracking."""

    def __init__(
        self,
        run_repository: RunRepository,
        *,
        ingest_jsonl_path: Path,
        dataset_root: Optional[Path] = None,
        delivery_service: Optional[TelemetryDeliveryService] = None,
    ) -> None:
        self.run_repository = run_repository
        self.dataset_root = dataset_root or DEFAULT_T1003_DIR
        self.delivery_service = delivery_service or TelemetryDeliveryService(ingest_jsonl_path)

        self._active_guard = threading.Lock()
        self._stop_events: Dict[str, threading.Event] = {}
        self._threads: Dict[str, threading.Thread] = {}

    def list_datasets(self) -> List[DatasetEntry]:
        return discover_t1003_datasets(self.dataset_root)

    def get_dataset(self, dataset_id: str) -> DatasetEntry:
        for entry in self.list_datasets():
            if entry.dataset_id == dataset_id:
                return entry
        raise DatasetNotFoundError(f"Dataset not found: {dataset_id}")

    def inspect_dataset(self, dataset_id: str) -> Dict[str, object]:
        entry = self.get_dataset(dataset_id)
        detail: Dict[str, object] = {
            "dataset_id": entry.dataset_id,
            "filename": entry.filename,
            "display_name": entry.display_name,
            "size_bytes": entry.size_bytes,
            "format": entry.format,
            "supported": entry.supported,
            "unsupported_reason": entry.unsupported_reason,
            "sha256": None,
            "event_count": None,
            "malformed_count": None,
            "event_id_distribution": {},
            "earliest_event_time": None,
            "latest_event_time": None,
        }
        if not entry.supported:
            return detail

        ds_path = Path(entry.path)
        detail["sha256"] = sha256_file(ds_path)
        parsed = parse_xml_log_file(ds_path)
        detail["event_count"] = len(parsed.events)
        detail["malformed_count"] = len(parsed.malformed)
        counts = Counter(ev.system.event_id or "unknown" for ev in parsed.events)
        detail["event_id_distribution"] = dict(sorted(counts.items()))

        sorted_times = sorted(
            (ev.system.time_created for ev in parsed.events if ev.system.time_created),
            key=lambda ts: parse_windows_timestamp_ns(ts) or 0,
        )
        if sorted_times:
            detail["earliest_event_time"] = sorted_times[0]
            detail["latest_event_time"] = sorted_times[-1]
        return detail

    def start_historical_replay(
        self,
        request: HistoricalReplayRequest,
        *,
        auth_principal: str,
    ) -> Dict[str, object]:
        entry = self.get_dataset(request.dataset_id)
        if not entry.supported:
            raise UnsupportedDatasetError(
                entry.unsupported_reason
                or f"Dataset {entry.dataset_id!r} is not supported for Sysmon replay."
            )

        ds_path = Path(entry.path)
        config_snapshot = {
            "dataset_filename": entry.filename,
            "dataset_sha256": sha256_file(ds_path),
            "speed": request.speed,
            "max_delay_seconds": request.max_delay_seconds,
            "limit": request.limit,
            "offset": request.offset,
            "event_ids": request.event_ids,
            "only_lsass_target": request.only_lsass_target,
            "sort_chronological": request.sort_chronological,
            "skip_duplicates": request.skip_duplicates,
        }

        run = self.run_repository.create_run(
            run_type="historical_replay",
            source_ref_id=entry.dataset_id,
            source_name=entry.display_name,
            created_by=request.created_by,
            auth_principal=auth_principal,
            planned_events=0,
            config=config_snapshot,
            simulated_host=None,  # Historical replay preserves original computer names.
            status="running",
        )
        run_id = str(run["run_id"])
        stop_event = threading.Event()
        thread = threading.Thread(
            target=self._run_worker,
            args=(run_id, entry, request, stop_event),
            name=f"replay-{run_id}",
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
            # No live thread (e.g., interrupted prior server restart) -> mark stopped cleanly.
            updated = self.run_repository.finish_run(
                run_id, status="stopped", error_summary="Stopped without active worker thread."
            )
            return updated or run
        return self.run_repository.get_run(run_id) or run

    def wait_for_run(self, run_id: str, timeout: float = 15.0) -> Optional[Dict[str, object]]:
        """Wait for a background replay thread to finish (used by tests & CLI checks)."""
        with self._active_guard:
            thread = self._threads.get(run_id)
        if thread is not None:
            thread.join(timeout=timeout)
        return self.run_repository.get_run(run_id)

    def _run_worker(
        self,
        run_id: str,
        entry: DatasetEntry,
        request: HistoricalReplayRequest,
        stop_event: threading.Event,
    ) -> None:
        final_status = "completed"
        error_summary: Optional[str] = None
        seen_fps: Set[str] = set()
        eid_filter = set(request.event_ids) if request.event_ids else None
        delivered_count = 0
        failed_count = 0
        seq = 0

        try:
            parse_result = parse_xml_log_file(entry.path)
            events = list(parse_result.events)
            if request.sort_chronological:
                events.sort(key=chronological_sort_key)

            filtered = [
                ev
                for ev in events
                if (eid_filter is None or (ev.system.event_id or "") in eid_filter)
                and (not request.only_lsass_target or is_lsass_target_event(ev))
            ]
            selected = filtered[request.offset : request.offset + request.limit]
            self.run_repository.set_planned_events(run_id, len(selected))

            prev_ts_ns: Optional[int] = None
            for ev in selected:
                if stop_event.is_set():
                    final_status = "stopped"
                    break

                if request.speed > 0:
                    curr_ts_ns = parse_windows_timestamp_ns(ev.system.time_created)
                    if prev_ts_ns is not None and curr_ts_ns is not None:
                        delta_s = (curr_ts_ns - prev_ts_ns) / 1_000_000_000.0
                        if delta_s > 0:
                            sleep_s = min(delta_s / request.speed, request.max_delay_seconds)
                            if sleep_s > 0 and stop_event.wait(timeout=sleep_s):
                                final_status = "stopped"
                                break
                    prev_ts_ns = curr_ts_ns

                seq += 1
                emitted_at = datetime.now(timezone.utc).isoformat()
                base_doc = to_wazuh_json(ev, include_raw_xml=False, replayed_at=emitted_at)
                fp = compute_event_fingerprint(base_doc["win"])
                prov = build_provenance_envelope(
                    run_id=run_id,
                    mode="historical_replay",
                    source_ref_id=entry.dataset_id,
                    event_seq=seq,
                    synthetic=False,
                    fingerprint=fp,
                    simulated_host=None,
                    emitted_at=emitted_at,
                )
                base_doc["soar_provenance"] = prov

                try:
                    deliv = self.delivery_service.deliver_event(
                        base_doc,
                        seen_fingerprints=seen_fps if request.skip_duplicates else None,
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
                    event_seq=seq,
                    event_fingerprint=fp,
                    event_id=ev.system.event_id,
                    event_timestamp=ev.system.time_created,
                    generated_at=emitted_at,
                    source_computer=ev.system.computer,
                    delivery_status=deliv_status,
                    delivery_error=deliv_err,
                    payload=base_doc,
                )

            if final_status == "completed" and failed_count > 0:
                final_status = "partial_failure" if delivered_count > 0 else "failed"
                error_summary = f"{failed_count} event(s) failed telemetry delivery."
        except Exception:
            final_status = "failed"
            error_summary = "Historical replay failed unexpectedly."
        finally:
            self.run_repository.finish_run(
                run_id, status=final_status, error_summary=error_summary
            )
            with self._active_guard:
                self._stop_events.pop(run_id, None)
                self._threads.pop(run_id, None)
