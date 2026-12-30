"""Parameterized SQLite repository for Phase 4A alert retrieval and status updates."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from .database import open_connection
from .schemas import AlertStatus


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _row_to_summary(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "alert_identity": row["alert_identity"],
        "index_name": row["index_name"],
        "doc_id": row["doc_id"],
        "rule_id": row["rule_id"],
        "rule_description": row["rule_description"],
        "rule_level": row["rule_level"],
        "rule_groups": json.loads(row["rule_groups_json"]),
        "mitre_ids": json.loads(row["mitre_ids_json"]),
        "mitre_tactics": json.loads(row["mitre_tactics_json"]),
        "mitre_techniques": json.loads(row["mitre_techniques_json"]),
        "agent_id": row["agent_id"],
        "agent_name": row["agent_name"],
        "agent_ip": row["agent_ip"],
        "event_timestamp": row["event_timestamp"],
        "ingestion_timestamp": row["ingestion_timestamp"],
        "indexed_timestamp": row["indexed_timestamp"],
        "source_computer": row["source_computer"],
        "event_id": row["event_id"],
        "event_record_id": row["event_record_id"],
        "channel": row["channel"],
        "provider_name": row["provider_name"],
        "source_image": row["source_image"],
        "target_image": row["target_image"],
        "granted_access": row["granted_access"],
        "decoder_name": row["decoder_name"],
        "run_id": row["run_id"],
        "source_mode": row["source_mode"],
        "source_ref_id": row["source_ref_id"],
        "event_fingerprint": row["event_fingerprint"],
        "first_seen_at": row["first_seen_at"],
        "last_seen_at": row["last_seen_at"],
        "status": row["status"],
    }


class AlertRepository:
    """Data-access layer keeping all SQL strictly parameterized."""

    def __init__(self, db_path: Union[str, Path]) -> None:
        self.db_path = Path(db_path)

    def count_all(self) -> int:
        conn = open_connection(self.db_path)
        try:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM alerts").fetchone()
            return int(row["cnt"])
        finally:
            conn.close()

    def list_alerts(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        min_level: Optional[int] = None,
        max_level: Optional[int] = None,
        rule_id: Optional[str] = None,
        rule_group: Optional[str] = None,
        agent_name: Optional[str] = None,
        source_computer: Optional[str] = None,
        status: Optional[AlertStatus] = None,
        mitre_id: Optional[str] = None,
        event_from: Optional[str] = None,
        event_to: Optional[str] = None,
        indexed_from: Optional[str] = None,
        indexed_to: Optional[str] = None,
        run_id: Optional[str] = None,
        source_mode: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], int]:
        """Query stored alerts with explicit filters and pagination."""
        clauses: List[str] = []
        params: List[Any] = []

        if min_level is not None:
            clauses.append("rule_level >= ?")
            params.append(min_level)
        if max_level is not None:
            clauses.append("rule_level <= ?")
            params.append(max_level)
        if rule_id:
            clauses.append("rule_id = ?")
            params.append(rule_id)
        if rule_group:
            clauses.append(
                "EXISTS (SELECT 1 FROM json_each(rule_groups_json) WHERE value = ?)"
            )
            params.append(rule_group)
        if agent_name:
            clauses.append("agent_name = ?")
            params.append(agent_name)
        if source_computer:
            clauses.append("source_computer = ?")
            params.append(source_computer)
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        if mitre_id:
            clauses.append(
                "EXISTS (SELECT 1 FROM json_each(mitre_ids_json) WHERE value = ?)"
            )
            params.append(mitre_id)
        if event_from:
            clauses.append("event_timestamp >= ?")
            params.append(event_from)
        if event_to:
            clauses.append("event_timestamp <= ?")
            params.append(event_to)
        if indexed_from:
            clauses.append("indexed_timestamp >= ?")
            params.append(indexed_from)
        if indexed_to:
            clauses.append("indexed_timestamp <= ?")
            params.append(indexed_to)
        if run_id:
            clauses.append("run_id = ?")
            params.append(run_id)
        if source_mode:
            clauses.append("source_mode = ?")
            params.append(source_mode)

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

        conn = open_connection(self.db_path)
        try:
            total_row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM alerts {where_sql}",
                params,
            ).fetchone()
            total = int(total_row["cnt"])

            rows = conn.execute(
                f"""
                SELECT * FROM alerts
                {where_sql}
                ORDER BY indexed_timestamp DESC, alert_identity ASC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
            return [_row_to_summary(row) for row in rows], total
        finally:
            conn.close()

    def get_alert(self, alert_identity: str) -> Optional[Dict[str, Any]]:
        """Return a single normalized alert, untouched raw evidence, and audit history."""
        conn = open_connection(self.db_path)
        try:
            row = conn.execute(
                "SELECT * FROM alerts WHERE alert_identity = ?",
                (alert_identity,),
            ).fetchone()
            if row is None:
                return None

            history_rows = conn.execute(
                """
                SELECT id, alert_identity, previous_status, new_status,
                       changed_by, reason, changed_at
                FROM alert_status_history
                WHERE alert_identity = ?
                ORDER BY changed_at ASC, id ASC
                """,
                (alert_identity,),
            ).fetchall()

            detail = _row_to_summary(row)
            detail["raw_alert"] = json.loads(row["raw_json"])
            detail["status_history"] = [dict(h) for h in history_rows]
            return detail
        finally:
            conn.close()

    def update_status(
        self,
        alert_identity: str,
        *,
        new_status: AlertStatus,
        changed_by: str,
        reason: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Update analyst status and append an audit row atomically.

        Original Wazuh evidence (`raw_json`, timestamps, rule fields, etc.) is
        strictly never modified.
        """
        now = _utc_now_iso()
        conn = open_connection(self.db_path)
        try:
            with conn:
                existing = conn.execute(
                    "SELECT status FROM alerts WHERE alert_identity = ?",
                    (alert_identity,),
                ).fetchone()
                if existing is None:
                    return None

                previous_status = existing["status"]
                conn.execute(
                    "UPDATE alerts SET status = ? WHERE alert_identity = ?",
                    (new_status.value, alert_identity),
                )
                conn.execute(
                    """
                    INSERT INTO alert_status_history (
                        alert_identity, previous_status, new_status,
                        changed_by, reason, changed_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        alert_identity,
                        previous_status,
                        new_status.value,
                        changed_by,
                        reason,
                        now,
                    ),
                )
            return self.get_alert(alert_identity)
        finally:
            conn.close()
