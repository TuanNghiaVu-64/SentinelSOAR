"""Transactional SQLite repository for Phase E4 Simulated Asset Inventory.

Every asset stored here has `is_simulated = 1` (enforced by a DB CHECK constraint).
Mutations performed by approved SOAR response actions write to both
`simulated_assets` and the append-only `simulated_asset_events` ledger inside
the caller's SQLite transaction.

ZERO real endpoints, accounts, processes, files, or firewalls are modified.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from .audit_logger import utc_now_iso
from .database import open_connection

ACTION_ASSET_TYPE_MAP: Dict[str, str] = {
    "isolate_host": "host",
    "disable_user": "user",
    "terminate_process": "process",
    "quarantine_file": "file",
    "block_ip": "ip",
    "collect_forensics": "host",
}

ACTION_TARGET_STATUS_MAP: Dict[str, str] = {
    "isolate_host": "isolated",
    "disable_user": "disabled",
    "terminate_process": "terminated",
    "quarantine_file": "quarantined",
    "block_ip": "blocked",
    "collect_forensics": "forensics_collected",
}


class AssetNotFoundError(Exception):
    """Raised when a referenced `asset_id` does not exist."""


class DuplicateAssetError(Exception):
    """Raised when an asset with the same `(asset_type, asset_key, scope_key)` exists."""


class AssetTypeMismatchError(ValueError):
    """Raised when a response action targets an incompatible simulated asset type."""


def _new_asset_id() -> str:
    date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
    return f"ASSET-{date_part}-{uuid.uuid4().hex[:8].upper()}"


def normalize_asset_key(raw: str) -> str:
    return raw.strip().lower()


def _scope_for_run(run_id: Optional[str]) -> str:
    return run_id.strip() if run_id and run_id.strip() else "manual"


def _row_to_summary(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "asset_id": row["asset_id"],
        "asset_type": row["asset_type"],
        "asset_key": row["asset_key"],
        "scope_key": row["scope_key"],
        "display_name": row["display_name"],
        "run_id": row["run_id"],
        "host_asset_id": row["host_asset_id"],
        "status": row["status"],
        "attributes": json.loads(row["attributes_json"]),
        "is_simulated": bool(row["is_simulated"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def append_asset_event_on_conn(
    conn: sqlite3.Connection,
    *,
    asset_id: str,
    response_id: Optional[str],
    run_id: Optional[str],
    previous_status: Optional[str],
    new_status: str,
    action_type: str,
    actor: str,
    auth_principal: str,
    details: Any,
    occurred_at: str,
) -> None:
    conn.execute(
        """
        INSERT INTO simulated_asset_events (
            asset_id, response_id, run_id, previous_status, new_status,
            action_type, actor, auth_principal, details_json, occurred_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            asset_id,
            response_id,
            run_id,
            previous_status,
            new_status,
            action_type,
            actor,
            auth_principal,
            json.dumps(details, ensure_ascii=False, sort_keys=True) if details is not None else None,
            occurred_at,
        ),
    )


def get_or_create_asset_on_conn(
    conn: sqlite3.Connection,
    *,
    asset_type: str,
    asset_key: str,
    display_name: str,
    run_id: Optional[str],
    host_asset_id: Optional[str],
    attributes: Optional[Dict[str, Any]],
    actor: str,
    auth_principal: str,
) -> str:
    """Idempotently register a simulated asset inside an active transaction."""
    norm_key = normalize_asset_key(asset_key)
    scope_key = _scope_for_run(run_id)
    existing = conn.execute(
        """
        SELECT asset_id FROM simulated_assets
        WHERE asset_type = ? AND asset_key = ? AND scope_key = ?
        """,
        (asset_type, norm_key, scope_key),
    ).fetchone()
    if existing is not None:
        return str(existing["asset_id"])

    asset_id = _new_asset_id()
    now = utc_now_iso()
    conn.execute(
        """
        INSERT INTO simulated_assets (
            asset_id, asset_type, asset_key, scope_key, display_name,
            run_id, host_asset_id, status, attributes_json, is_simulated,
            created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, 1, ?, ?)
        """,
        (
            asset_id,
            asset_type,
            norm_key,
            scope_key,
            display_name.strip(),
            run_id,
            host_asset_id,
            json.dumps(attributes or {}, ensure_ascii=False, sort_keys=True),
            now,
            now,
        ),
    )
    append_asset_event_on_conn(
        conn,
        asset_id=asset_id,
        response_id=None,
        run_id=run_id,
        previous_status=None,
        new_status="active",
        action_type="registered",
        actor=actor,
        auth_principal=auth_principal,
        details={"source": "run_auto_registration" if run_id else "manual_fixture", "is_simulated": True},
        occurred_at=now,
    )
    return asset_id


def apply_response_effect_on_conn(
    conn: sqlite3.Connection,
    *,
    asset_id: str,
    action_id: str,
    response_id: str,
    actor: str,
    auth_principal: str,
    details: Dict[str, Any],
    occurred_at: str,
) -> Dict[str, Any]:
    """Mutate a simulated asset's state transactionally after approved execution."""
    row = conn.execute(
        "SELECT * FROM simulated_assets WHERE asset_id = ?",
        (asset_id,),
    ).fetchone()
    if row is None:
        raise AssetNotFoundError(f"Simulated asset not found: {asset_id}")

    expected_type = ACTION_ASSET_TYPE_MAP.get(action_id)
    if expected_type is None:
        raise AssetTypeMismatchError(f"Action '{action_id}' has no simulated asset mapping.")
    if row["asset_type"] != expected_type:
        raise AssetTypeMismatchError(
            f"Action '{action_id}' requires asset_type='{expected_type}', "
            f"got '{row['asset_type']}'."
        )

    prev_status = str(row["status"])
    desired_status = ACTION_TARGET_STATUS_MAP[action_id]
    # Preserve 'isolated' when collecting forensic metadata on an already-isolated host.
    if action_id == "collect_forensics" and prev_status == "isolated":
        new_status = "isolated"
    else:
        new_status = desired_status

    conn.execute(
        "UPDATE simulated_assets SET status = ?, updated_at = ? WHERE asset_id = ?",
        (new_status, occurred_at, asset_id),
    )
    event_details = {
        **details,
        "action_id": action_id,
        "simulation": True,
        "real_endpoint_modified": False,
    }
    append_asset_event_on_conn(
        conn,
        asset_id=asset_id,
        response_id=response_id,
        run_id=row["run_id"],
        previous_status=prev_status,
        new_status=new_status,
        action_type=action_id,
        actor=actor,
        auth_principal=auth_principal,
        details=event_details,
        occurred_at=occurred_at,
    )
    return {
        "asset_id": asset_id,
        "asset_type": str(row["asset_type"]),
        "display_name": str(row["display_name"]),
        "previous_status": prev_status,
        "new_status": new_status,
        "is_simulated": True,
        "real_endpoint_modified": False,
    }


def assert_asset_compatible_for_action_on_conn(
    conn: sqlite3.Connection,
    *,
    asset_id: str,
    action_id: str,
) -> sqlite3.Row:
    row = conn.execute(
        "SELECT * FROM simulated_assets WHERE asset_id = ?",
        (asset_id,),
    ).fetchone()
    if row is None:
        raise AssetNotFoundError(f"Simulated asset not found: {asset_id}")
    expected_type = ACTION_ASSET_TYPE_MAP.get(action_id)
    if expected_type and row["asset_type"] != expected_type:
        raise AssetTypeMismatchError(
            f"Action '{action_id}' requires asset_type='{expected_type}', "
            f"got '{row['asset_type']}'."
        )
    return row


class AssetRepository:
    """Data-access layer for simulated asset inventory & append-only event ledger."""

    def __init__(self, db_path: Union[str, Path]) -> None:
        self.db_path = Path(db_path)

    def create_asset(
        self,
        *,
        asset_type: str,
        asset_key: str,
        display_name: str,
        run_id: Optional[str] = None,
        host_asset_id: Optional[str] = None,
        attributes: Optional[Dict[str, Any]] = None,
        created_by: str = "analyst",
        auth_principal: str = "api_key_client",
    ) -> Dict[str, Any]:
        norm_key = normalize_asset_key(asset_key)
        scope_key = _scope_for_run(run_id)
        asset_id = _new_asset_id()
        now = utc_now_iso()

        conn = open_connection(self.db_path)
        try:
            with conn:
                if run_id is not None:
                    run_row = conn.execute(
                        "SELECT run_id FROM simulation_runs WHERE run_id = ?",
                        (run_id,),
                    ).fetchone()
                    if run_row is None:
                        raise AssetNotFoundError(f"Simulation run not found: {run_id}")
                if host_asset_id is not None:
                    host_row = conn.execute(
                        "SELECT asset_id FROM simulated_assets WHERE asset_id = ?",
                        (host_asset_id,),
                    ).fetchone()
                    if host_row is None:
                        raise AssetNotFoundError(f"Parent host asset not found: {host_asset_id}")
                try:
                    conn.execute(
                        """
                        INSERT INTO simulated_assets (
                            asset_id, asset_type, asset_key, scope_key, display_name,
                            run_id, host_asset_id, status, attributes_json, is_simulated,
                            created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, 1, ?, ?)
                        """,
                        (
                            asset_id,
                            asset_type,
                            norm_key,
                            scope_key,
                            display_name.strip(),
                            run_id,
                            host_asset_id,
                            json.dumps(attributes or {}, ensure_ascii=False, sort_keys=True),
                            now,
                            now,
                        ),
                    )
                except sqlite3.IntegrityError as exc:
                    raise DuplicateAssetError(
                        f"Simulated {asset_type} asset '{norm_key}' already exists in scope '{scope_key}'."
                    ) from exc

                append_asset_event_on_conn(
                    conn,
                    asset_id=asset_id,
                    response_id=None,
                    run_id=run_id,
                    previous_status=None,
                    new_status="active",
                    action_type="registered",
                    actor=created_by,
                    auth_principal=auth_principal,
                    details={"source": "manual_fixture", "is_simulated": True},
                    occurred_at=now,
                )
            return self._fetch_detail_on_conn(conn, asset_id)
        finally:
            conn.close()

    def register_from_synthetic_events(
        self,
        *,
        run_id: str,
        simulated_host: str,
        simulated_user: str,
        events: List[Any],
        actor: str,
        auth_principal: str,
    ) -> List[str]:
        """Register host, user, process, and file simulated assets for a synthetic run."""
        registered_ids: List[str] = []
        conn = open_connection(self.db_path)
        try:
            with conn:
                host_id = get_or_create_asset_on_conn(
                    conn,
                    asset_type="host",
                    asset_key=simulated_host,
                    display_name=simulated_host,
                    run_id=run_id,
                    host_asset_id=None,
                    attributes={"hostname": simulated_host, "source_mode": "synthetic_simulation"},
                    actor=actor,
                    auth_principal=auth_principal,
                )
                registered_ids.append(host_id)

                user_id = get_or_create_asset_on_conn(
                    conn,
                    asset_type="user",
                    asset_key=simulated_user,
                    display_name=simulated_user,
                    run_id=run_id,
                    host_asset_id=host_id,
                    attributes={"account": simulated_user, "hostname": simulated_host},
                    actor=actor,
                    auth_principal=auth_principal,
                )
                registered_ids.append(user_id)

                for ev in events:
                    win = ev.payload.get("win", {})
                    ed = win.get("eventdata", {}) if isinstance(win, dict) else {}
                    eid = str(ev.event_id)
                    if eid in ("1", "8", "10"):
                        proc_img = ed.get("image") or ed.get("sourceImage")
                        proc_pid = ed.get("processId") or ed.get("sourceProcessId")
                        proc_guid = ed.get("processGuid") or ed.get("sourceProcessGUID")
                        if proc_img:
                            key = f"{simulated_host}:{proc_pid or '0'}:{proc_img}"
                            registered_ids.append(
                                get_or_create_asset_on_conn(
                                    conn,
                                    asset_type="process",
                                    asset_key=key,
                                    display_name=f"{proc_img} (PID {proc_pid or '?'})",
                                    run_id=run_id,
                                    host_asset_id=host_id,
                                    attributes={
                                        "hostname": simulated_host,
                                        "process_image": proc_img,
                                        "process_id": proc_pid,
                                        "process_guid": proc_guid,
                                    },
                                    actor=actor,
                                    auth_principal=auth_principal,
                                )
                            )
                    if eid == "11" and ed.get("targetFilename"):
                        fpath = str(ed["targetFilename"])
                        key = f"{simulated_host}:{fpath}"
                        registered_ids.append(
                            get_or_create_asset_on_conn(
                                conn,
                                asset_type="file",
                                asset_key=key,
                                display_name=fpath,
                                run_id=run_id,
                                host_asset_id=host_id,
                                attributes={
                                    "hostname": simulated_host,
                                    "file_path": fpath,
                                    "created_by_image": ed.get("image"),
                                },
                                actor=actor,
                                auth_principal=auth_principal,
                            )
                        )
            return list(dict.fromkeys(registered_ids))
        finally:
            conn.close()

    def _fetch_detail_on_conn(self, conn: sqlite3.Connection, asset_id: str) -> Dict[str, Any]:
        row = conn.execute(
            "SELECT * FROM simulated_assets WHERE asset_id = ?",
            (asset_id,),
        ).fetchone()
        if row is None:
            raise AssetNotFoundError(f"Simulated asset not found: {asset_id}")
        ev_rows = conn.execute(
            """
            SELECT event_id, asset_id, response_id, run_id, previous_status,
                   new_status, action_type, actor, auth_principal, details_json, occurred_at
            FROM simulated_asset_events
            WHERE asset_id = ?
            ORDER BY occurred_at ASC, event_id ASC
            """,
            (asset_id,),
        ).fetchall()
        detail = _row_to_summary(row)
        detail["events"] = [
            {
                "event_id": int(e["event_id"]),
                "asset_id": e["asset_id"],
                "response_id": e["response_id"],
                "run_id": e["run_id"],
                "previous_status": e["previous_status"],
                "new_status": e["new_status"],
                "action_type": e["action_type"],
                "actor": e["actor"],
                "auth_principal": e["auth_principal"],
                "details": json.loads(e["details_json"]) if e["details_json"] else None,
                "occurred_at": e["occurred_at"],
            }
            for e in ev_rows
        ]
        return detail

    def get_asset(self, asset_id: str) -> Dict[str, Any]:
        conn = open_connection(self.db_path)
        try:
            return self._fetch_detail_on_conn(conn, asset_id)
        finally:
            conn.close()

    def list_assets(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        asset_type: Optional[str] = None,
        status: Optional[str] = None,
        run_id: Optional[str] = None,
        search: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], int]:
        clauses: List[str] = []
        params: List[Any] = []
        if asset_type:
            clauses.append("asset_type = ?")
            params.append(asset_type)
        if status:
            clauses.append("status = ?")
            params.append(status)
        if run_id:
            clauses.append("run_id = ?")
            params.append(run_id)
        if search and search.strip():
            like = f"%{search.strip().lower()}%"
            clauses.append("(LOWER(display_name) LIKE ? OR LOWER(asset_key) LIKE ?)")
            params.extend([like, like])
        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

        conn = open_connection(self.db_path)
        try:
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM simulated_assets {where_sql}",
                    params,
                ).fetchone()["cnt"]
            )
            rows = conn.execute(
                f"""
                SELECT * FROM simulated_assets
                {where_sql}
                ORDER BY updated_at DESC, asset_id ASC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
            return [_row_to_summary(r) for r in rows], total
        finally:
            conn.close()
