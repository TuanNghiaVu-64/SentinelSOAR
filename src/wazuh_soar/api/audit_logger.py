"""Transactional append-only incident audit helper (Phase 4C).

All incident, alert-link, note, finding, and future Phase 4D response mutations
should call `append_audit_event()` on the **same SQLite connection** inside the
active `with conn:` transaction so state changes and audit records commit or
roll back atomically.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any, Optional


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _to_json_or_none(value: Any) -> Optional[str]:
    if value is None:
        return None
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def append_audit_event(
    conn: sqlite3.Connection,
    *,
    incident_id: str,
    action: str,
    actor: str,
    description: str,
    entity_type: Optional[str] = None,
    entity_id: Optional[str] = None,
    previous_value: Any = None,
    new_value: Any = None,
    occurred_at: Optional[str] = None,
) -> int:
    """Append one immutable record to `incident_audit_log` inside an active transaction."""
    ts = occurred_at or utc_now_iso()
    cur = conn.execute(
        """
        INSERT INTO incident_audit_log (
            incident_id, action, actor, entity_type, entity_id,
            previous_value_json, new_value_json, description, occurred_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            incident_id,
            action,
            actor,
            entity_type,
            entity_id,
            _to_json_or_none(previous_value),
            _to_json_or_none(new_value),
            description,
            ts,
        ),
    )
    return int(cur.lastrowid)
