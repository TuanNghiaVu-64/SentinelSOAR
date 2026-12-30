"""Parameterized transactional SQLite repository for Phase 4C Investigation Workspace.

Covers:
- Investigation notes with immutable revision history and soft deletion.
- Structured investigation findings (never auto-confirming hypotheses).
- Unified chronological incident timeline separating source security events from
  analyst actions (and reserving `response_action` for Phase 4D).
- Paginated evidence viewer returning untouched raw Wazuh alert JSON with
  explicit missing fields (`None`) and clear host vs agent / event-time vs
  ingestion-time separation.
- Read-only access to append-only `incident_audit_log`.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from .audit_logger import append_audit_event, utc_now_iso
from .database import open_connection
from .incident_repository import IncidentNotFoundError
from .investigation_schemas import (
    ConfidenceLevel,
    FindingType,
    TimelineSourceCategory,
)


class NoteNotFoundError(Exception):
    """Raised when a note does not exist under the given incident."""


class NoteDeletedError(Exception):
    """Raised when trying to edit or re-delete a soft-deleted note."""


class FindingNotFoundError(Exception):
    """Raised when a finding does not exist under the given incident."""


def _new_note_id() -> str:
    date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
    return f"NOTE-{date_part}-{uuid.uuid4().hex[:8].upper()}"


def _new_finding_id() -> str:
    date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
    return f"FIND-{date_part}-{uuid.uuid4().hex[:8].upper()}"


def _clean_opt(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text == "-":
        return None
    return text


def _parse_ts_sort_key(ts: Optional[str]) -> Tuple[int, float, str]:
    """Parse ISO-8601 UTC timestamp for accurate chronological sorting."""
    if not ts:
        return (1, float("inf"), "")
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    if "." in cleaned:
        head, tail = cleaned.split(".", 1)
        tz_idx = max(tail.find("+"), tail.find("-"))
        if tz_idx != -1:
            frac, tz = tail[:tz_idx], tail[tz_idx:]
            cleaned = f"{head}.{frac[:6]}{tz}"
        else:
            cleaned = f"{head}.{tail[:6]}"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return (1, float("inf"), ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (0, dt.timestamp(), ts)


def _decode_json_opt(value: Optional[str]) -> Any:
    if value is None:
        return None
    return json.loads(value)


def _row_to_note_summary(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "note_id": row["note_id"],
        "incident_id": row["incident_id"],
        "author": row["author"],
        "content": row["content"],
        "is_deleted": bool(row["is_deleted"]),
        "deleted_at": row["deleted_at"],
        "deleted_by": row["deleted_by"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "revision_count": int(row["revision_count"]),
    }


def _row_to_note_history(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "history_id": int(row["history_id"]),
        "note_id": row["note_id"],
        "incident_id": row["incident_id"],
        "version": int(row["version"]),
        "previous_content": row["previous_content"],
        "new_content": row["new_content"],
        "edited_by": row["edited_by"],
        "change_type": row["change_type"],
        "changed_at": row["changed_at"],
    }


def _row_to_finding(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "finding_id": row["finding_id"],
        "incident_id": row["incident_id"],
        "analyst": row["analyst"],
        "finding_type": row["finding_type"],
        "title": row["title"],
        "description": row["description"],
        "confidence": row["confidence"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


class InvestigationRepository:
    """Transactional data-access layer for notes, findings, timeline, evidence, and audit."""

    def __init__(self, db_path: Union[str, Path]) -> None:
        self.db_path = Path(db_path)

    def _require_incident(self, conn: sqlite3.Connection, incident_id: str) -> None:
        row = conn.execute(
            "SELECT incident_id FROM incidents WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()
        if row is None:
            raise IncidentNotFoundError(f"Incident not found: {incident_id}")

    def _fetch_note_detail_on_conn(
        self, conn: sqlite3.Connection, incident_id: str, note_id: str
    ) -> Optional[Dict[str, Any]]:
        row = conn.execute(
            """
            SELECT n.*,
                   (SELECT COUNT(*) FROM incident_note_history h WHERE h.note_id = n.note_id)
                   AS revision_count
            FROM incident_notes n
            WHERE n.incident_id = ? AND n.note_id = ?
            """,
            (incident_id, note_id),
        ).fetchone()
        if row is None:
            return None

        history_rows = conn.execute(
            """
            SELECT history_id, note_id, incident_id, version, previous_content,
                   new_content, edited_by, change_type, changed_at
            FROM incident_note_history
            WHERE note_id = ? AND incident_id = ?
            ORDER BY version ASC, history_id ASC
            """,
            (note_id, incident_id),
        ).fetchall()
        detail = _row_to_note_summary(row)
        detail["history"] = [_row_to_note_history(h) for h in history_rows]
        return detail

    # --- Notes ---

    def create_note(
        self,
        incident_id: str,
        *,
        author: str,
        content: str,
    ) -> Dict[str, Any]:
        now = utc_now_iso()
        note_id = _new_note_id()
        conn = open_connection(self.db_path)
        try:
            with conn:
                self._require_incident(conn, incident_id)
                conn.execute(
                    """
                    INSERT INTO incident_notes (
                        note_id, incident_id, author, content,
                        is_deleted, deleted_at, deleted_by, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, 0, NULL, NULL, ?, ?)
                    """,
                    (note_id, incident_id, author, content, now, now),
                )
                conn.execute(
                    """
                    INSERT INTO incident_note_history (
                        note_id, incident_id, version, previous_content,
                        new_content, edited_by, change_type, changed_at
                    ) VALUES (?, ?, 1, NULL, ?, ?, 'created', ?)
                    """,
                    (note_id, incident_id, content, author, now),
                )
                append_audit_event(
                    conn,
                    incident_id=incident_id,
                    action="note_created",
                    actor=author,
                    entity_type="note",
                    entity_id=note_id,
                    previous_value=None,
                    new_value={"content": content, "author": author, "version": 1},
                    description=f"Added investigation note {note_id}.",
                    occurred_at=now,
                )
                conn.execute(
                    "UPDATE incidents SET updated_at = ? WHERE incident_id = ?",
                    (now, incident_id),
                )
            detail = self._fetch_note_detail_on_conn(conn, incident_id, note_id)
            assert detail is not None
            return detail
        finally:
            conn.close()

    def list_notes(
        self,
        incident_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
        include_deleted: bool = False,
    ) -> Tuple[List[Dict[str, Any]], int]:
        conn = open_connection(self.db_path)
        try:
            self._require_incident(conn, incident_id)
            where_sql = "WHERE n.incident_id = ?"
            params: List[Any] = [incident_id]
            if not include_deleted:
                where_sql += " AND n.is_deleted = 0"

            total = int(
                conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM incident_notes n {where_sql}",
                    params,
                ).fetchone()["cnt"]
            )
            rows = conn.execute(
                f"""
                SELECT n.*,
                       (SELECT COUNT(*) FROM incident_note_history h WHERE h.note_id = n.note_id)
                       AS revision_count
                FROM incident_notes n
                {where_sql}
                ORDER BY n.created_at ASC, n.note_id ASC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
            return [_row_to_note_summary(r) for r in rows], total
        finally:
            conn.close()

    def get_note(self, incident_id: str, note_id: str) -> Dict[str, Any]:
        conn = open_connection(self.db_path)
        try:
            self._require_incident(conn, incident_id)
            detail = self._fetch_note_detail_on_conn(conn, incident_id, note_id)
            if detail is None:
                raise NoteNotFoundError(f"Note not found: {note_id}")
            return detail
        finally:
            conn.close()

    def update_note(
        self,
        incident_id: str,
        note_id: str,
        *,
        editor: str,
        content: str,
    ) -> Dict[str, Any]:
        now = utc_now_iso()
        conn = open_connection(self.db_path)
        try:
            with conn:
                self._require_incident(conn, incident_id)
                existing = conn.execute(
                    """
                    SELECT content, is_deleted FROM incident_notes
                    WHERE incident_id = ? AND note_id = ?
                    """,
                    (incident_id, note_id),
                ).fetchone()
                if existing is None:
                    raise NoteNotFoundError(f"Note not found: {note_id}")
                if int(existing["is_deleted"]) == 1:
                    raise NoteDeletedError(f"Note {note_id} is soft-deleted and cannot be edited.")

                prev_content = existing["content"]
                if prev_content == content:
                    detail = self._fetch_note_detail_on_conn(conn, incident_id, note_id)
                    assert detail is not None
                    return detail

                next_version = int(
                    conn.execute(
                        "SELECT COALESCE(MAX(version), 0) + 1 AS v FROM incident_note_history WHERE note_id = ?",
                        (note_id,),
                    ).fetchone()["v"]
                )
                conn.execute(
                    """
                    UPDATE incident_notes
                    SET content = ?, updated_at = ?
                    WHERE incident_id = ? AND note_id = ?
                    """,
                    (content, now, incident_id, note_id),
                )
                conn.execute(
                    """
                    INSERT INTO incident_note_history (
                        note_id, incident_id, version, previous_content,
                        new_content, edited_by, change_type, changed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'updated', ?)
                    """,
                    (note_id, incident_id, next_version, prev_content, content, editor, now),
                )
                append_audit_event(
                    conn,
                    incident_id=incident_id,
                    action="note_updated",
                    actor=editor,
                    entity_type="note",
                    entity_id=note_id,
                    previous_value={"content": prev_content, "version": next_version - 1},
                    new_value={"content": content, "version": next_version},
                    description=f"Updated investigation note {note_id} (v{next_version}).",
                    occurred_at=now,
                )
                conn.execute(
                    "UPDATE incidents SET updated_at = ? WHERE incident_id = ?",
                    (now, incident_id),
                )
            detail = self._fetch_note_detail_on_conn(conn, incident_id, note_id)
            assert detail is not None
            return detail
        finally:
            conn.close()

    def soft_delete_note(
        self,
        incident_id: str,
        note_id: str,
        *,
        deleted_by: str,
    ) -> Dict[str, Any]:
        """Soft-delete a note while preserving its content, history, and audit record."""
        now = utc_now_iso()
        conn = open_connection(self.db_path)
        try:
            with conn:
                self._require_incident(conn, incident_id)
                existing = conn.execute(
                    """
                    SELECT content, is_deleted FROM incident_notes
                    WHERE incident_id = ? AND note_id = ?
                    """,
                    (incident_id, note_id),
                ).fetchone()
                if existing is None:
                    raise NoteNotFoundError(f"Note not found: {note_id}")
                if int(existing["is_deleted"]) == 1:
                    raise NoteDeletedError(f"Note {note_id} is already soft-deleted.")

                prev_content = existing["content"]
                next_version = int(
                    conn.execute(
                        "SELECT COALESCE(MAX(version), 0) + 1 AS v FROM incident_note_history WHERE note_id = ?",
                        (note_id,),
                    ).fetchone()["v"]
                )
                conn.execute(
                    """
                    UPDATE incident_notes
                    SET is_deleted = 1, deleted_at = ?, deleted_by = ?, updated_at = ?
                    WHERE incident_id = ? AND note_id = ?
                    """,
                    (now, deleted_by, now, incident_id, note_id),
                )
                conn.execute(
                    """
                    INSERT INTO incident_note_history (
                        note_id, incident_id, version, previous_content,
                        new_content, edited_by, change_type, changed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'soft_deleted', ?)
                    """,
                    (note_id, incident_id, next_version, prev_content, prev_content, deleted_by, now),
                )
                append_audit_event(
                    conn,
                    incident_id=incident_id,
                    action="note_deleted",
                    actor=deleted_by,
                    entity_type="note",
                    entity_id=note_id,
                    previous_value={"is_deleted": False, "content": prev_content},
                    new_value={"is_deleted": True, "deleted_at": now},
                    description=f"Soft-deleted investigation note {note_id} (history preserved).",
                    occurred_at=now,
                )
                conn.execute(
                    "UPDATE incidents SET updated_at = ? WHERE incident_id = ?",
                    (now, incident_id),
                )
            detail = self._fetch_note_detail_on_conn(conn, incident_id, note_id)
            assert detail is not None
            return detail
        finally:
            conn.close()

    # --- Findings ---

    def create_finding(
        self,
        incident_id: str,
        *,
        analyst: str,
        finding_type: FindingType,
        title: str,
        description: str,
        confidence: ConfidenceLevel,
    ) -> Dict[str, Any]:
        now = utc_now_iso()
        finding_id = _new_finding_id()
        conn = open_connection(self.db_path)
        try:
            with conn:
                self._require_incident(conn, incident_id)
                conn.execute(
                    """
                    INSERT INTO incident_findings (
                        finding_id, incident_id, analyst, finding_type,
                        title, description, confidence, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        finding_id,
                        incident_id,
                        analyst,
                        finding_type.value,
                        title,
                        description,
                        confidence.value,
                        now,
                        now,
                    ),
                )
                append_audit_event(
                    conn,
                    incident_id=incident_id,
                    action="finding_created",
                    actor=analyst,
                    entity_type="finding",
                    entity_id=finding_id,
                    previous_value=None,
                    new_value={
                        "finding_type": finding_type.value,
                        "title": title,
                        "confidence": confidence.value,
                    },
                    description=(
                        f"Recorded {finding_type.value} finding {finding_id}: "
                        f"{title} (confidence: {confidence.value})."
                    ),
                    occurred_at=now,
                )
                conn.execute(
                    "UPDATE incidents SET updated_at = ? WHERE incident_id = ?",
                    (now, incident_id),
                )
            row = conn.execute(
                "SELECT * FROM incident_findings WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()
            assert row is not None
            return _row_to_finding(row)
        finally:
            conn.close()

    def list_findings(
        self,
        incident_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
        finding_type: Optional[FindingType] = None,
        confidence: Optional[ConfidenceLevel] = None,
    ) -> Tuple[List[Dict[str, Any]], int]:
        conn = open_connection(self.db_path)
        try:
            self._require_incident(conn, incident_id)
            clauses = ["incident_id = ?"]
            params: List[Any] = [incident_id]
            if finding_type is not None:
                clauses.append("finding_type = ?")
                params.append(finding_type.value)
            if confidence is not None:
                clauses.append("confidence = ?")
                params.append(confidence.value)

            where_sql = "WHERE " + " AND ".join(clauses)
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM incident_findings {where_sql}",
                    params,
                ).fetchone()["cnt"]
            )
            rows = conn.execute(
                f"""
                SELECT * FROM incident_findings
                {where_sql}
                ORDER BY created_at ASC, finding_id ASC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
            return [_row_to_finding(r) for r in rows], total
        finally:
            conn.close()

    def update_finding(
        self,
        incident_id: str,
        finding_id: str,
        *,
        updated_by: str,
        fields: Dict[str, Any],
    ) -> Dict[str, Any]:
        allowed = {"finding_type", "title", "description", "confidence"}
        updates = {k: v for k, v in fields.items() if k in allowed}
        now = utc_now_iso()
        conn = open_connection(self.db_path)
        try:
            with conn:
                self._require_incident(conn, incident_id)
                existing = conn.execute(
                    """
                    SELECT * FROM incident_findings
                    WHERE incident_id = ? AND finding_id = ?
                    """,
                    (incident_id, finding_id),
                ).fetchone()
                if existing is None:
                    raise FindingNotFoundError(f"Finding not found: {finding_id}")

                prev_diff: Dict[str, Any] = {}
                new_diff: Dict[str, Any] = {}
                set_parts: List[str] = []
                params: List[Any] = []
                for key, val in updates.items():
                    norm_val = val.value if hasattr(val, "value") else val
                    if existing[key] != norm_val:
                        prev_diff[key] = existing[key]
                        new_diff[key] = norm_val
                        set_parts.append(f"{key} = ?")
                        params.append(norm_val)

                if not set_parts:
                    return _row_to_finding(existing)

                set_parts.append("updated_at = ?")
                params.append(now)
                params.extend([incident_id, finding_id])
                conn.execute(
                    f"""
                    UPDATE incident_findings
                    SET {', '.join(set_parts)}
                    WHERE incident_id = ? AND finding_id = ?
                    """,
                    params,
                )
                append_audit_event(
                    conn,
                    incident_id=incident_id,
                    action="finding_updated",
                    actor=updated_by,
                    entity_type="finding",
                    entity_id=finding_id,
                    previous_value=prev_diff,
                    new_value=new_diff,
                    description=(
                        f"Updated finding {finding_id} fields: {', '.join(sorted(new_diff))}."
                    ),
                    occurred_at=now,
                )
                conn.execute(
                    "UPDATE incidents SET updated_at = ? WHERE incident_id = ?",
                    (now, incident_id),
                )
            row = conn.execute(
                "SELECT * FROM incident_findings WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()
            assert row is not None
            return _row_to_finding(row)
        finally:
            conn.close()

    # --- Evidence Viewer ---

    def get_evidence(
        self,
        incident_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> Tuple[List[Dict[str, Any]], int]:
        conn = open_connection(self.db_path)
        try:
            self._require_incident(conn, incident_id)
            total = int(
                conn.execute(
                    "SELECT COUNT(*) AS cnt FROM incident_alerts WHERE incident_id = ?",
                    (incident_id,),
                ).fetchone()["cnt"]
            )
            rows = conn.execute(
                """
                SELECT a.*,
                       ia.added_at, ia.added_by, ia.reason, ia.correlation_rule
                FROM incident_alerts ia
                JOIN alerts a ON a.alert_identity = ia.alert_identity
                WHERE ia.incident_id = ?
                ORDER BY a.event_timestamp ASC, a.alert_identity ASC
                LIMIT ? OFFSET ?
                """,
                (incident_id, limit, offset),
            ).fetchall()

            items: List[Dict[str, Any]] = []
            for r in rows:
                raw_alert = json.loads(r["raw_json"])
                ed = raw_alert.get("data", {}).get("win", {}).get("eventdata", {})

                source_guid = (
                    _clean_opt(ed.get("sourceProcessGUID"))
                    or _clean_opt(ed.get("sourceProcessGuid"))
                    or _clean_opt(ed.get("processGuid"))
                )
                target_guid = _clean_opt(ed.get("targetProcessGUID")) or _clean_opt(
                    ed.get("targetProcessGuid")
                )

                items.append(
                    {
                        "alert_identity": r["alert_identity"],
                        "index_name": r["index_name"],
                        "doc_id": r["doc_id"],
                        "rule_id": r["rule_id"],
                        "rule_description": r["rule_description"],
                        "rule_level": r["rule_level"],
                        "rule_groups": json.loads(r["rule_groups_json"]),
                        "mitre_ids": json.loads(r["mitre_ids_json"]),
                        "mitre_tactics": json.loads(r["mitre_tactics_json"]),
                        "mitre_techniques": json.loads(r["mitre_techniques_json"]),
                        "source_computer": r["source_computer"],
                        "agent": {
                            "agent_id": r["agent_id"],
                            "agent_name": r["agent_name"],
                            "agent_ip": r["agent_ip"],
                        },
                        "timestamps": {
                            "original_event_timestamp": r["event_timestamp"],
                            "wazuh_ingestion_timestamp": r["ingestion_timestamp"],
                            "wazuh_indexed_timestamp": r["indexed_timestamp"],
                            "first_seen_at": r["first_seen_at"],
                            "last_seen_at": r["last_seen_at"],
                        },
                        "event": {
                            "event_id": r["event_id"],
                            "event_record_id": r["event_record_id"],
                            "channel": r["channel"],
                            "provider_name": r["provider_name"],
                            "decoder_name": r["decoder_name"],
                        },
                        "process": {
                            "source_image": r["source_image"] or _clean_opt(ed.get("image")),
                            "target_image": r["target_image"] or _clean_opt(ed.get("targetFilename")),
                            "granted_access": r["granted_access"],
                            "command_line": _clean_opt(ed.get("commandLine")),
                            "parent_image": _clean_opt(ed.get("parentImage")),
                            "parent_command_line": _clean_opt(ed.get("parentCommandLine")),
                            # Real actor account only — never Sysmon's S-1-5-18 service SID.
                            "user_account": _clean_opt(ed.get("user")),
                            "source_process_guid": source_guid,
                            "target_process_guid": target_guid,
                            "call_trace": _clean_opt(ed.get("callTrace")),
                        },
                        "alert_status": r["status"],
                        "association": {
                            "added_at": r["added_at"],
                            "added_by": r["added_by"],
                            "reason": r["reason"],
                            "correlation_rule": r["correlation_rule"],
                        },
                        "raw_alert": raw_alert,
                    }
                )
            return items, total
        finally:
            conn.close()

    # --- Unified Chronological Timeline ---

    def get_timeline(
        self,
        incident_id: str,
        *,
        limit: int = 100,
        offset: int = 0,
        include_security_events: bool = True,
        event_type: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], int]:
        conn = open_connection(self.db_path)
        try:
            self._require_incident(conn, incident_id)
            entries: List[Dict[str, Any]] = []

            audit_rows = conn.execute(
                """
                SELECT audit_id, incident_id, action, actor, entity_type, entity_id,
                       previous_value_json, new_value_json, description, occurred_at
                FROM incident_audit_log
                WHERE incident_id = ?
                ORDER BY occurred_at ASC, audit_id ASC
                """,
                (incident_id,),
            ).fetchall()

            for r in audit_rows:
                action = r["action"]
                category = (
                    TimelineSourceCategory.RESPONSE_ACTION.value
                    if action.startswith("response_")
                    else TimelineSourceCategory.ANALYST_ACTION.value
                )
                entries.append(
                    {
                        "event_id": f"AUDIT-{r['audit_id']}",
                        "incident_id": r["incident_id"],
                        "event_type": action,
                        "source_category": category,
                        "description": r["description"],
                        "actor": r["actor"],
                        "event_timestamp": r["occurred_at"],
                        "metadata": {
                            "audit_id": int(r["audit_id"]),
                            "entity_type": r["entity_type"],
                            "entity_id": r["entity_id"],
                            "previous_value": _decode_json_opt(r["previous_value_json"]),
                            "new_value": _decode_json_opt(r["new_value_json"]),
                        },
                    }
                )

            if include_security_events:
                alert_rows = conn.execute(
                    """
                    SELECT a.alert_identity, a.rule_id, a.rule_description, a.rule_level,
                           a.mitre_ids_json, a.source_computer, a.agent_name,
                           a.event_id, a.event_record_id,
                           a.event_timestamp, a.ingestion_timestamp, a.indexed_timestamp,
                           a.source_image, a.target_image, a.granted_access
                    FROM incident_alerts ia
                    JOIN alerts a ON a.alert_identity = ia.alert_identity
                    WHERE ia.incident_id = ?
                    ORDER BY a.event_timestamp ASC, a.alert_identity ASC
                    """,
                    (incident_id,),
                ).fetchall()

                for a in alert_rows:
                    ev_ts = a["event_timestamp"] or a["indexed_timestamp"] or ""
                    host = a["source_computer"] or a["agent_name"] or "unknown-host"
                    entries.append(
                        {
                            "event_id": f"ALERT-{a['alert_identity']}",
                            "incident_id": incident_id,
                            "event_type": "source_security_event",
                            "source_category": TimelineSourceCategory.SECURITY_EVENT.value,
                            "description": (
                                f"Rule {a['rule_id']} (lvl {a['rule_level']}): "
                                f"{a['rule_description']}"
                            ),
                            "actor": host,
                            "event_timestamp": ev_ts,
                            "metadata": {
                                "alert_identity": a["alert_identity"],
                                "rule_id": a["rule_id"],
                                "rule_level": a["rule_level"],
                                "mitre_ids": json.loads(a["mitre_ids_json"]),
                                "sysmon_event_id": a["event_id"],
                                "event_record_id": a["event_record_id"],
                                "source_computer": a["source_computer"],
                                "collecting_agent_name": a["agent_name"],
                                "original_event_timestamp": a["event_timestamp"],
                                "wazuh_ingestion_timestamp": a["ingestion_timestamp"],
                                "wazuh_indexed_timestamp": a["indexed_timestamp"],
                                "source_image": a["source_image"],
                                "target_image": a["target_image"],
                                "granted_access": a["granted_access"],
                            },
                        }
                    )

            # Include Phase 4A alert status transitions for alerts linked to this incident.
            status_rows = conn.execute(
                """
                SELECT h.id, h.alert_identity, h.previous_status, h.new_status,
                       h.changed_by, h.reason, h.changed_at
                FROM alert_status_history h
                JOIN incident_alerts ia ON ia.alert_identity = h.alert_identity
                WHERE ia.incident_id = ?
                ORDER BY h.changed_at ASC, h.id ASC
                """,
                (incident_id,),
            ).fetchall()

            for h in status_rows:
                entries.append(
                    {
                        "event_id": f"ALERT-STATUS-{h['id']}",
                        "incident_id": incident_id,
                        "event_type": "alert_status_changed",
                        "source_category": TimelineSourceCategory.ANALYST_ACTION.value,
                        "description": (
                            f"Alert {h['alert_identity']} status changed from "
                            f"{h['previous_status']!r} to {h['new_status']!r}."
                        ),
                        "actor": h["changed_by"],
                        "event_timestamp": h["changed_at"],
                        "metadata": {
                            "history_id": int(h["id"]),
                            "alert_identity": h["alert_identity"],
                            "previous_status": h["previous_status"],
                            "new_status": h["new_status"],
                            "reason": h["reason"],
                        },
                    }
                )

            if event_type:
                entries = [e for e in entries if e["event_type"] == event_type]

            entries.sort(
                key=lambda e: (
                    _parse_ts_sort_key(e["event_timestamp"]),
                    0 if e["source_category"] == TimelineSourceCategory.SECURITY_EVENT.value else 1,
                    e["event_id"],
                )
            )
            total = len(entries)
            return entries[offset : offset + limit], total
        finally:
            conn.close()

    # --- Append-Only Audit Log ---

    def list_audit_log(
        self,
        incident_id: str,
        *,
        limit: int = 100,
        offset: int = 0,
        action: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], int]:
        conn = open_connection(self.db_path)
        try:
            self._require_incident(conn, incident_id)
            clauses = ["incident_id = ?"]
            params: List[Any] = [incident_id]
            if action:
                clauses.append("action = ?")
                params.append(action)

            where_sql = "WHERE " + " AND ".join(clauses)
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM incident_audit_log {where_sql}",
                    params,
                ).fetchone()["cnt"]
            )
            rows = conn.execute(
                f"""
                SELECT audit_id, incident_id, action, actor, entity_type, entity_id,
                       previous_value_json, new_value_json, description, occurred_at
                FROM incident_audit_log
                {where_sql}
                ORDER BY occurred_at ASC, audit_id ASC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()

            items = [
                {
                    "audit_id": int(r["audit_id"]),
                    "incident_id": r["incident_id"],
                    "action": r["action"],
                    "actor": r["actor"],
                    "entity_type": r["entity_type"],
                    "entity_id": r["entity_id"],
                    "previous_value": _decode_json_opt(r["previous_value_json"]),
                    "new_value": _decode_json_opt(r["new_value_json"]),
                    "description": r["description"],
                    "occurred_at": r["occurred_at"],
                }
                for r in rows
            ]
            return items, total
        finally:
            conn.close()
