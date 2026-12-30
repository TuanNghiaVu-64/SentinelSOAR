"""Parameterized SQLite repository for Phase 4B incidents and many-to-many links."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from .audit_logger import append_audit_event
from .database import open_connection
from .incident_schemas import (
    IncidentClassification,
    IncidentPriority,
    IncidentSeverity,
    IncidentStatus,
)


class IncidentNotFoundError(Exception):
    """Raised when an incident_id does not exist."""


class AlertNotFoundError(Exception):
    """Raised when one or more requested alert_identity values do not exist."""

    def __init__(self, missing_ids: List[str]) -> None:
        super().__init__(f"Alert(s) not found: {', '.join(missing_ids)}")
        self.missing_ids = missing_ids


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_incident_id() -> str:
    date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
    return f"INC-{date_part}-{uuid.uuid4().hex[:8].upper()}"


def _row_to_summary(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "incident_id": row["incident_id"],
        "title": row["title"],
        "description": row["description"],
        "severity": row["severity"],
        "priority": row["priority"],
        "status": row["status"],
        "classification": row["classification"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "created_by": row["created_by"],
        "assigned_to": row["assigned_to"],
        "resolved_at": row["resolved_at"],
        "alert_count": int(row["alert_count"]),
    }


def _row_to_alert_item(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "alert_identity": row["alert_identity"],
        "rule_id": row["rule_id"],
        "rule_description": row["rule_description"],
        "rule_level": row["rule_level"],
        "mitre_ids": json.loads(row["mitre_ids_json"]),
        "agent_name": row["agent_name"],
        "source_computer": row["source_computer"],
        "event_id": row["event_id"],
        "event_record_id": row["event_record_id"],
        "event_timestamp": row["event_timestamp"],
        "indexed_timestamp": row["indexed_timestamp"],
        "alert_status": row["alert_status"],
        "added_at": row["added_at"],
        "added_by": row["added_by"],
        "reason": row["reason"],
        "correlation_rule": row["correlation_rule"],
    }


class IncidentRepository:
    """Transactional SQLite data-access layer for incidents and alert associations."""

    def __init__(self, db_path: Union[str, Path]) -> None:
        self.db_path = Path(db_path)

    def _verify_alerts_exist(self, conn: sqlite3.Connection, alert_ids: List[str]) -> List[str]:
        unique_ids = list(dict.fromkeys(alert_ids))
        if not unique_ids:
            return []
        placeholders = ",".join("?" for _ in unique_ids)
        rows = conn.execute(
            f"SELECT alert_identity FROM alerts WHERE alert_identity IN ({placeholders})",
            unique_ids,
        ).fetchall()
        found = {r["alert_identity"] for r in rows}
        missing = [aid for aid in unique_ids if aid not in found]
        if missing:
            raise AlertNotFoundError(missing)
        return unique_ids

    def _fetch_detail_on_conn(
        self, conn: sqlite3.Connection, incident_id: str
    ) -> Optional[Dict[str, Any]]:
        row = conn.execute(
            """
            SELECT i.*,
                   (SELECT COUNT(*) FROM incident_alerts ia WHERE ia.incident_id = i.incident_id)
                   AS alert_count
            FROM incidents i
            WHERE i.incident_id = ?
            """,
            (incident_id,),
        ).fetchone()
        if row is None:
            return None

        alert_rows = conn.execute(
            """
            SELECT a.alert_identity, a.rule_id, a.rule_description, a.rule_level,
                   a.mitre_ids_json, a.agent_name, a.source_computer,
                   a.event_id, a.event_record_id,
                   a.event_timestamp, a.indexed_timestamp,
                   a.status AS alert_status,
                   ia.added_at, ia.added_by, ia.reason, ia.correlation_rule
            FROM incident_alerts ia
            JOIN alerts a ON a.alert_identity = ia.alert_identity
            WHERE ia.incident_id = ?
            ORDER BY a.event_timestamp ASC, a.alert_identity ASC
            """,
            (incident_id,),
        ).fetchall()

        detail = _row_to_summary(row)
        detail["alerts"] = [_row_to_alert_item(r) for r in alert_rows]
        return detail

    def create_incident(
        self,
        *,
        title: str,
        description: Optional[str],
        severity: IncidentSeverity,
        priority: IncidentPriority,
        classification: IncidentClassification,
        created_by: str,
        assigned_to: Optional[str],
        alert_ids: List[str],
        association_reason: str,
    ) -> Dict[str, Any]:
        """Create an incident and link any initial alerts inside ONE atomic transaction."""
        now = _utc_now_iso()
        incident_id = _new_incident_id()
        conn = open_connection(self.db_path)
        try:
            with conn:
                unique_alert_ids = self._verify_alerts_exist(conn, alert_ids)
                conn.execute(
                    """
                    INSERT INTO incidents (
                        incident_id, title, description, severity, priority,
                        status, classification, created_at, updated_at,
                        created_by, assigned_to, resolved_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                    """,
                    (
                        incident_id,
                        title,
                        description,
                        severity.value,
                        priority.value,
                        IncidentStatus.NEW.value,
                        classification.value,
                        now,
                        now,
                        created_by,
                        assigned_to,
                    ),
                )
                for aid in unique_alert_ids:
                    conn.execute(
                        """
                        INSERT INTO incident_alerts (
                            incident_id, alert_identity, added_at, added_by,
                            reason, correlation_rule
                        ) VALUES (?, ?, ?, ?, ?, NULL)
                        """,
                        (incident_id, aid, now, created_by, association_reason),
                    )
                append_audit_event(
                    conn,
                    incident_id=incident_id,
                    action="incident_created",
                    actor=created_by,
                    entity_type="incident",
                    entity_id=incident_id,
                    previous_value=None,
                    new_value={
                        "title": title,
                        "severity": severity.value,
                        "priority": priority.value,
                        "status": IncidentStatus.NEW.value,
                        "classification": classification.value,
                        "assigned_to": assigned_to,
                        "initial_alert_count": len(unique_alert_ids),
                    },
                    description=(
                        f"Created incident {incident_id}: {title} "
                        f"(severity={severity.value}, priority={priority.value})."
                    ),
                    occurred_at=now,
                )
                for aid in unique_alert_ids:
                    append_audit_event(
                        conn,
                        incident_id=incident_id,
                        action="alert_linked",
                        actor=created_by,
                        entity_type="alert_link",
                        entity_id=aid,
                        previous_value=None,
                        new_value={"alert_identity": aid, "reason": association_reason},
                        description=f"Linked alert {aid} to incident ({association_reason}).",
                        occurred_at=now,
                    )
            detail = self._fetch_detail_on_conn(conn, incident_id)
            assert detail is not None
            return detail
        finally:
            conn.close()

    def list_incidents(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        status: Optional[IncidentStatus] = None,
        severity: Optional[IncidentSeverity] = None,
        priority: Optional[IncidentPriority] = None,
        classification: Optional[IncidentClassification] = None,
        assigned_to: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], int]:
        clauses: List[str] = []
        params: List[Any] = []

        if status is not None:
            clauses.append("i.status = ?")
            params.append(status.value)
        if severity is not None:
            clauses.append("i.severity = ?")
            params.append(severity.value)
        if priority is not None:
            clauses.append("i.priority = ?")
            params.append(priority.value)
        if classification is not None:
            clauses.append("i.classification = ?")
            params.append(classification.value)
        if assigned_to:
            clauses.append("i.assigned_to = ?")
            params.append(assigned_to)

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        conn = open_connection(self.db_path)
        try:
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM incidents i {where_sql}", params
                ).fetchone()["cnt"]
            )
            rows = conn.execute(
                f"""
                SELECT i.*,
                       (SELECT COUNT(*) FROM incident_alerts ia WHERE ia.incident_id = i.incident_id)
                       AS alert_count
                FROM incidents i
                {where_sql}
                ORDER BY i.created_at DESC, i.incident_id ASC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
            return [_row_to_summary(r) for r in rows], total
        finally:
            conn.close()

    def get_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        conn = open_connection(self.db_path)
        try:
            return self._fetch_detail_on_conn(conn, incident_id)
        finally:
            conn.close()

    def update_incident(
        self,
        incident_id: str,
        *,
        fields: Dict[str, Any],
        updated_by: str = "local-analyst",
    ) -> Optional[Dict[str, Any]]:
        """Update allowed mutable fields on an incident inside a transaction with audit rows."""
        allowed = {
            "title",
            "description",
            "severity",
            "priority",
            "status",
            "classification",
            "assigned_to",
        }
        updates = {k: v for k, v in fields.items() if k in allowed}
        now = _utc_now_iso()

        conn = open_connection(self.db_path)
        try:
            with conn:
                existing = conn.execute(
                    """
                    SELECT title, description, severity, priority, status,
                           classification, assigned_to, resolved_at
                    FROM incidents WHERE incident_id = ?
                    """,
                    (incident_id,),
                ).fetchone()
                if existing is None:
                    return None

                if not updates:
                    return self._fetch_detail_on_conn(conn, incident_id)

                set_parts: List[str] = []
                params: List[Any] = []
                changed_fields: Dict[str, Tuple[Any, Any]] = {}
                for key, val in updates.items():
                    norm_val = val.value if hasattr(val, "value") else val
                    if existing[key] != norm_val:
                        changed_fields[key] = (existing[key], norm_val)
                        set_parts.append(f"{key} = ?")
                        params.append(norm_val)

                if not changed_fields:
                    return self._fetch_detail_on_conn(conn, incident_id)

                if "status" in changed_fields:
                    new_st = changed_fields["status"][1]
                    if new_st in (IncidentStatus.RESOLVED.value, IncidentStatus.CLOSED.value):
                        if existing["resolved_at"] is None:
                            set_parts.append("resolved_at = ?")
                            params.append(now)
                    elif existing["resolved_at"] is not None:
                        set_parts.append("resolved_at = NULL")

                set_parts.append("updated_at = ?")
                params.append(now)
                params.append(incident_id)

                conn.execute(
                    f"UPDATE incidents SET {', '.join(set_parts)} WHERE incident_id = ?",
                    params,
                )

                action_map = {
                    "status": "status_changed",
                    "severity": "severity_changed",
                    "priority": "priority_changed",
                    "classification": "classification_changed",
                    "assigned_to": "assignment_changed",
                }
                generic_prev: Dict[str, Any] = {}
                generic_new: Dict[str, Any] = {}
                for field_name, (prev_val, new_val) in changed_fields.items():
                    if field_name in action_map:
                        append_audit_event(
                            conn,
                            incident_id=incident_id,
                            action=action_map[field_name],
                            actor=updated_by,
                            entity_type="incident",
                            entity_id=incident_id,
                            previous_value={field_name: prev_val},
                            new_value={field_name: new_val},
                            description=(
                                f"Changed {field_name} from {prev_val!r} to {new_val!r}."
                            ),
                            occurred_at=now,
                        )
                    else:
                        generic_prev[field_name] = prev_val
                        generic_new[field_name] = new_val
                if generic_new:
                    append_audit_event(
                        conn,
                        incident_id=incident_id,
                        action="incident_updated",
                        actor=updated_by,
                        entity_type="incident",
                        entity_id=incident_id,
                        previous_value=generic_prev,
                        new_value=generic_new,
                        description=(
                            f"Updated incident fields: {', '.join(sorted(generic_new))}."
                        ),
                        occurred_at=now,
                    )
            return self._fetch_detail_on_conn(conn, incident_id)
        finally:
            conn.close()

    def add_alerts(
        self,
        incident_id: str,
        *,
        alert_ids: List[str],
        added_by: str,
        reason: str,
        correlation_rule: Optional[str] = None,
    ) -> Tuple[int, int, Dict[str, Any]]:
        """Associate alerts with an incident atomically, skipping duplicate links."""
        now = _utc_now_iso()
        conn = open_connection(self.db_path)
        try:
            with conn:
                inc = conn.execute(
                    "SELECT incident_id FROM incidents WHERE incident_id = ?",
                    (incident_id,),
                ).fetchone()
                if inc is None:
                    raise IncidentNotFoundError(f"Incident not found: {incident_id}")

                unique_alert_ids = self._verify_alerts_exist(conn, alert_ids)
                added = 0
                duplicates = 0
                for aid in unique_alert_ids:
                    cur = conn.execute(
                        """
                        INSERT OR IGNORE INTO incident_alerts (
                            incident_id, alert_identity, added_at, added_by,
                            reason, correlation_rule
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (incident_id, aid, now, added_by, reason, correlation_rule),
                    )
                    if cur.rowcount == 1:
                        added += 1
                        append_audit_event(
                            conn,
                            incident_id=incident_id,
                            action="alert_linked",
                            actor=added_by,
                            entity_type="alert_link",
                            entity_id=aid,
                            previous_value=None,
                            new_value={
                                "alert_identity": aid,
                                "reason": reason,
                                "correlation_rule": correlation_rule,
                            },
                            description=f"Linked alert {aid} to incident ({reason}).",
                            occurred_at=now,
                        )
                    else:
                        duplicates += 1

                if added > 0:
                    conn.execute(
                        "UPDATE incidents SET updated_at = ? WHERE incident_id = ?",
                        (now, incident_id),
                    )
            detail = self._fetch_detail_on_conn(conn, incident_id)
            assert detail is not None
            return added, duplicates, detail
        finally:
            conn.close()

    def remove_alert(
        self,
        incident_id: str,
        alert_identity: str,
        *,
        removed_by: str = "local-analyst",
        reason: Optional[str] = None,
    ) -> bool:
        """Remove an association ONLY — never deletes the underlying alert."""
        now = _utc_now_iso()
        conn = open_connection(self.db_path)
        try:
            with conn:
                inc = conn.execute(
                    "SELECT incident_id FROM incidents WHERE incident_id = ?",
                    (incident_id,),
                ).fetchone()
                if inc is None:
                    raise IncidentNotFoundError(f"Incident not found: {incident_id}")

                prev_link = conn.execute(
                    """
                    SELECT added_by, reason, correlation_rule
                    FROM incident_alerts
                    WHERE incident_id = ? AND alert_identity = ?
                    """,
                    (incident_id, alert_identity),
                ).fetchone()
                cur = conn.execute(
                    "DELETE FROM incident_alerts WHERE incident_id = ? AND alert_identity = ?",
                    (incident_id, alert_identity),
                )
                removed = cur.rowcount == 1
                if removed:
                    append_audit_event(
                        conn,
                        incident_id=incident_id,
                        action="alert_unlinked",
                        actor=removed_by,
                        entity_type="alert_link",
                        entity_id=alert_identity,
                        previous_value={
                            "alert_identity": alert_identity,
                            "added_by": prev_link["added_by"] if prev_link else None,
                            "link_reason": prev_link["reason"] if prev_link else None,
                            "correlation_rule": (
                                prev_link["correlation_rule"] if prev_link else None
                            ),
                        },
                        new_value={"alert_preserved": True, "removal_reason": reason},
                        description=(
                            f"Unlinked alert {alert_identity} from incident "
                            "(original alert preserved)."
                        ),
                        occurred_at=now,
                    )
                    conn.execute(
                        "UPDATE incidents SET updated_at = ? WHERE incident_id = ?",
                        (now, incident_id),
                    )
                return removed
        finally:
            conn.close()
