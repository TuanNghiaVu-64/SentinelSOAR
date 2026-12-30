"""Transactional SQLite repository for `simulation_runs` and `generated_telemetry`."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from wazuh_soar.telemetry.provenance import SOURCE_MODES, generate_run_hostname, generate_run_id

from .database import open_connection

VALID_RUN_STATUSES = frozenset(
    {"queued", "running", "paused", "stopped", "completed", "partial_failure", "failed"}
)
TERMINAL_RUN_STATUSES = frozenset({"stopped", "completed", "partial_failure", "failed"})
VALID_DELIVERY_STATUSES = frozenset(
    {"pending", "delivered", "skipped_duplicate", "failed"}
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_telemetry_id() -> str:
    return f"TEL-{uuid.uuid4().hex[:12].upper()}"


def _row_to_run(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "run_id": row["run_id"],
        "run_type": row["run_type"],
        "source_ref_id": row["source_ref_id"],
        "source_name": row["source_name"],
        "simulated_host": row["simulated_host"],
        "config": json.loads(row["config_json"]),
        "status": row["status"],
        "created_by": row["created_by"],
        "auth_principal": row["auth_principal"],
        "planned_events": int(row["planned_events"]),
        "generated_events": int(row["generated_events"]),
        "delivered_events": int(row["delivered_events"]),
        "skipped_duplicates": int(row["skipped_duplicates"]),
        "failed_events": int(row["failed_events"]),
        "error_summary": row["error_summary"],
        "started_at": row["started_at"],
        "ended_at": row["ended_at"],
        "updated_at": row["updated_at"],
    }


class RunRepository:
    """Transactional SQLite persistence for simulation/replay run provenance."""

    def __init__(self, db_path: Union[str, Path]) -> None:
        self.db_path = Path(db_path)

    def create_run(
        self,
        *,
        run_type: str,
        source_ref_id: str,
        source_name: str,
        created_by: str,
        auth_principal: str,
        planned_events: int = 0,
        config: Optional[Dict[str, Any]] = None,
        simulated_host: Optional[str] = None,
        run_id: Optional[str] = None,
        status: str = "running",
    ) -> Dict[str, Any]:
        if run_type not in SOURCE_MODES:
            raise ValueError(f"Invalid run_type: {run_type!r}")
        if status not in VALID_RUN_STATUSES:
            raise ValueError(f"Invalid run status: {status!r}")

        rid = run_id or generate_run_id()
        # Synthetic simulations always receive a unique per-run hostname by default.
        host = (
            simulated_host.strip()
            if simulated_host and simulated_host.strip()
            else (generate_run_hostname(rid) if run_type == "synthetic_simulation" else None)
        )
        now = _utc_now_iso()
        conn = open_connection(self.db_path)
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO simulation_runs (
                        run_id, run_type, source_ref_id, source_name, simulated_host,
                        config_json, status, created_by, auth_principal,
                        planned_events, generated_events, delivered_events,
                        skipped_duplicates, failed_events, error_summary,
                        started_at, ended_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, 0, NULL, ?, NULL, ?)
                    """,
                    (
                        rid,
                        run_type,
                        source_ref_id,
                        source_name,
                        host,
                        json.dumps(config or {}, sort_keys=True),
                        status,
                        created_by,
                        auth_principal,
                        int(planned_events),
                        now,
                        now,
                    ),
                )
            row = conn.execute(
                "SELECT * FROM simulation_runs WHERE run_id = ?", (rid,)
            ).fetchone()
            assert row is not None
            return _row_to_run(row)
        finally:
            conn.close()

    def record_telemetry(
        self,
        *,
        run_id: str,
        event_seq: int,
        event_fingerprint: str,
        event_id: Optional[str],
        event_timestamp: Optional[str],
        generated_at: str,
        source_computer: Optional[str],
        delivery_status: str,
        payload: Dict[str, Any],
        delivery_error: Optional[str] = None,
    ) -> str:
        if delivery_status not in VALID_DELIVERY_STATUSES:
            raise ValueError(f"Invalid delivery_status: {delivery_status!r}")
        tid = _new_telemetry_id()
        now = _utc_now_iso()
        conn = open_connection(self.db_path)
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO generated_telemetry (
                        telemetry_id, run_id, event_seq, event_fingerprint,
                        event_id, event_timestamp, generated_at, source_computer,
                        delivery_status, delivery_error, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tid,
                        run_id,
                        int(event_seq),
                        event_fingerprint,
                        event_id,
                        event_timestamp,
                        generated_at,
                        source_computer,
                        delivery_status,
                        delivery_error,
                        json.dumps(payload, ensure_ascii=False, sort_keys=True),
                    ),
                )
                deliv_inc = 1 if delivery_status == "delivered" else 0
                skip_inc = 1 if delivery_status == "skipped_duplicate" else 0
                fail_inc = 1 if delivery_status == "failed" else 0
                conn.execute(
                    """
                    UPDATE simulation_runs
                    SET generated_events = generated_events + 1,
                        delivered_events = delivered_events + ?,
                        skipped_duplicates = skipped_duplicates + ?,
                        failed_events = failed_events + ?,
                        updated_at = ?
                    WHERE run_id = ?
                    """,
                    (deliv_inc, skip_inc, fail_inc, now, run_id),
                )
            return tid
        finally:
            conn.close()

    def finish_run(
        self,
        run_id: str,
        *,
        status: str,
        error_summary: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        if status not in VALID_RUN_STATUSES:
            raise ValueError(f"Invalid run status: {status!r}")
        now = _utc_now_iso()
        ended = now if status in TERMINAL_RUN_STATUSES else None
        conn = open_connection(self.db_path)
        try:
            with conn:
                cur = conn.execute(
                    """
                    UPDATE simulation_runs
                    SET status = ?, error_summary = ?, ended_at = COALESCE(?, ended_at), updated_at = ?
                    WHERE run_id = ?
                    """,
                    (status, error_summary, ended, now, run_id),
                )
                if cur.rowcount == 0:
                    return None
            row = conn.execute(
                "SELECT * FROM simulation_runs WHERE run_id = ?", (run_id,)
            ).fetchone()
            return _row_to_run(row) if row else None
        finally:
            conn.close()

    def set_planned_events(self, run_id: str, planned_events: int) -> None:
        now = _utc_now_iso()
        conn = open_connection(self.db_path)
        try:
            with conn:
                conn.execute(
                    "UPDATE simulation_runs SET planned_events = ?, updated_at = ? WHERE run_id = ?",
                    (int(planned_events), now, run_id),
                )
        finally:
            conn.close()

    def count_alerts_for_run(self, run_id: str) -> int:
        conn = open_connection(self.db_path)
        try:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM alerts WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            return int(row["cnt"])
        finally:
            conn.close()

    def get_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        conn = open_connection(self.db_path)
        try:
            row = conn.execute(
                "SELECT * FROM simulation_runs WHERE run_id = ?", (run_id,)
            ).fetchone()
            if row is None:
                return None
            rec = _row_to_run(row)
            rec["linked_alerts_count"] = int(
                conn.execute(
                    "SELECT COUNT(*) AS cnt FROM alerts WHERE run_id = ?",
                    (run_id,),
                ).fetchone()["cnt"]
            )
            return rec
        finally:
            conn.close()

    def list_runs(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        run_type: Optional[str] = None,
        status: Optional[str] = None,
        source_ref_id: Optional[str] = None,
    ) -> tuple[List[Dict[str, Any]], int]:
        clauses: List[str] = []
        params: List[Any] = []
        if run_type:
            clauses.append("r.run_type = ?")
            params.append(run_type)
        if status:
            clauses.append("r.status = ?")
            params.append(status)
        if source_ref_id:
            clauses.append("r.source_ref_id = ?")
            params.append(source_ref_id)
        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

        conn = open_connection(self.db_path)
        try:
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM simulation_runs r {where_sql}",
                    params,
                ).fetchone()["cnt"]
            )
            rows = conn.execute(
                f"""
                SELECT r.*,
                       (SELECT COUNT(*) FROM alerts a WHERE a.run_id = r.run_id)
                       AS linked_alerts_count
                FROM simulation_runs r
                {where_sql}
                ORDER BY r.started_at DESC, r.run_id ASC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
            items: List[Dict[str, Any]] = []
            for row in rows:
                rec = _row_to_run(row)
                rec["linked_alerts_count"] = int(row["linked_alerts_count"])
                items.append(rec)
            return items, total
        finally:
            conn.close()

    def list_telemetry(self, run_id: str) -> List[Dict[str, Any]]:
        items, _ = self.list_telemetry_paginated(run_id, limit=10000, offset=0)
        return items

    def list_telemetry_paginated(
        self,
        run_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
        delivery_status: Optional[str] = None,
    ) -> tuple[List[Dict[str, Any]], int]:
        clauses = ["run_id = ?"]
        params: List[Any] = [run_id]
        if delivery_status:
            clauses.append("delivery_status = ?")
            params.append(delivery_status)
        where_sql = "WHERE " + " AND ".join(clauses)

        conn = open_connection(self.db_path)
        try:
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM generated_telemetry {where_sql}",
                    params,
                ).fetchone()["cnt"]
            )
            rows = conn.execute(
                f"""
                SELECT telemetry_id, run_id, event_seq, event_fingerprint,
                       event_id, event_timestamp, generated_at, source_computer,
                       delivery_status, delivery_error, payload_json
                FROM generated_telemetry
                {where_sql}
                ORDER BY event_seq ASC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
            items = [
                {
                    "telemetry_id": r["telemetry_id"],
                    "run_id": r["run_id"],
                    "event_seq": int(r["event_seq"]),
                    "event_fingerprint": r["event_fingerprint"],
                    "event_id": r["event_id"],
                    "event_timestamp": r["event_timestamp"],
                    "generated_at": r["generated_at"],
                    "source_computer": r["source_computer"],
                    "delivery_status": r["delivery_status"],
                    "delivery_error": r["delivery_error"],
                    "payload": json.loads(r["payload_json"]),
                }
                for r in rows
            ]
            return items, total
        finally:
            conn.close()

    def list_alerts_for_run(
        self,
        run_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[List[Dict[str, Any]], int]:
        from .alert_repository import _row_to_summary

        conn = open_connection(self.db_path)
        try:
            total = int(
                conn.execute(
                    "SELECT COUNT(*) AS cnt FROM alerts WHERE run_id = ?",
                    (run_id,),
                ).fetchone()["cnt"]
            )
            rows = conn.execute(
                """
                SELECT * FROM alerts
                WHERE run_id = ?
                ORDER BY event_timestamp ASC, alert_identity ASC
                LIMIT ? OFFSET ?
                """,
                (run_id, limit, offset),
            ).fetchall()
            return [_row_to_summary(r) for r in rows], total
        finally:
            conn.close()
