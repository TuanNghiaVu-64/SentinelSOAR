"""Transactional SQLite repository and state machine for Phase 4D responses.

Safety & integrity guarantees:
- Strict explicit transition table (`VALID_TRANSITIONS`); no ad-hoc status jumps.
- Simulated separation of duties: `approver` cannot match `requested_by`
  (case-insensitive). Both claimed actor AND backend `auth_principal` are stored.
- Atomic claim (`BEGIN IMMEDIATE` + conditional `WHERE status = 'approved'`)
  prevents duplicate/concurrent execution across independent SQLite connections.
- Appends immutable rows to `response_action_history`, `response_approvals`,
  and (when `incident_id` is set) `incident_audit_log` inside the SAME transaction.
- Synchronous local simulation ONLY — never executes shells, scripts, or real
  endpoint actions. If the process crashes during `executing`, restart does NOT
  silently re-execute the action.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Tuple, Union

from .asset_repository import (
    AssetNotFoundError,
    apply_response_effect_on_conn,
    assert_asset_compatible_for_action_on_conn,
)
from .audit_logger import append_audit_event, utc_now_iso
from .database import open_connection
from .response_catalog import get_action_definition
from .response_engine import (
    SimulationExecutionError,
    SimulationValidationError,
    execute_simulation,
    validate_action_parameters,
)
from .response_schemas import ApprovalDecision, ResponseStatus


VALID_TRANSITIONS: Dict[ResponseStatus, FrozenSet[ResponseStatus]] = {
    ResponseStatus.PENDING_APPROVAL: frozenset(
        {ResponseStatus.APPROVED, ResponseStatus.REJECTED}
    ),
    ResponseStatus.APPROVED: frozenset(
        {ResponseStatus.EXECUTING, ResponseStatus.CANCELLED, ResponseStatus.FAILED}
    ),
    ResponseStatus.EXECUTING: frozenset(
        {ResponseStatus.COMPLETED, ResponseStatus.FAILED}
    ),
    ResponseStatus.REJECTED: frozenset(),
    ResponseStatus.CANCELLED: frozenset(),
    ResponseStatus.COMPLETED: frozenset(),
    ResponseStatus.FAILED: frozenset(),
}


class ResponseNotFoundError(Exception):
    """Raised when a response_id does not exist."""


class TargetNotFoundError(Exception):
    """Raised when a referenced incident_id or alert_identity does not exist."""


class UnknownActionError(ValueError):
    """Raised when action_id is not in the static server catalog."""


class InvalidTransitionError(Exception):
    """Raised when a lifecycle transition violates VALID_TRANSITIONS."""


class SelfApprovalError(Exception):
    """Raised when the original requester attempts to approve their own request."""


def _new_response_id() -> str:
    date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
    return f"RESP-{date_part}-{uuid.uuid4().hex[:8].upper()}"


def _to_json_opt(value: Any) -> Optional[str]:
    if value is None:
        return None
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _from_json_opt(value: Optional[str]) -> Any:
    if value is None:
        return None
    return json.loads(value)


def _row_to_summary(row: sqlite3.Row) -> Dict[str, Any]:
    col_names = set(row.keys())
    return {
        "response_id": row["response_id"],
        "incident_id": row["incident_id"],
        "alert_identity": row["alert_identity"],
        "target_asset_id": row["target_asset_id"] if "target_asset_id" in col_names else None,
        "run_id": row["run_id"] if "run_id" in col_names else None,
        "action_id": row["action_id"],
        "action_name": row["action_name"],
        "risk_level": row["risk_level"],
        "parameters": json.loads(row["parameters_json"]),
        "status": row["status"],
        "requested_by": row["requested_by"],
        "requested_auth_principal": row["requested_auth_principal"],
        "requested_at": row["requested_at"],
        "request_reason": row["request_reason"],
        "approved_by": row["approved_by"],
        "approved_auth_principal": row["approved_auth_principal"],
        "approved_at": row["approved_at"],
        "rejected_by": row["rejected_by"],
        "rejected_auth_principal": row["rejected_auth_principal"],
        "rejected_at": row["rejected_at"],
        "rejection_reason": row["rejection_reason"],
        "cancelled_by": row["cancelled_by"],
        "cancelled_auth_principal": row["cancelled_auth_principal"],
        "cancelled_at": row["cancelled_at"],
        "cancellation_reason": row["cancellation_reason"],
        "executed_by": row["executed_by"],
        "executed_auth_principal": row["executed_auth_principal"],
        "executed_at": row["executed_at"],
        "completed_at": row["completed_at"],
        "simulation_result": _from_json_opt(row["simulation_result_json"]),
        "error_message": row["error_message"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _assert_transition_allowed(current_status: str, target: ResponseStatus) -> ResponseStatus:
    cur = ResponseStatus(current_status)
    allowed = VALID_TRANSITIONS.get(cur, frozenset())
    if target not in allowed:
        raise InvalidTransitionError(
            f"Invalid transition from '{cur.value}' to '{target.value}'."
        )
    return cur


class ResponseRepository:
    """Transactional data-access layer for simulated response requests."""

    def __init__(
        self,
        db_path: Union[str, Path],
        *,
        simulation_runner: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None,
        asset_effect_applier: Optional[Callable[..., Dict[str, Any]]] = None,
    ) -> None:
        self.db_path = Path(db_path)
        self._simulation_runner = simulation_runner or execute_simulation
        self._asset_effect_applier = asset_effect_applier or apply_response_effect_on_conn

    def _append_history(
        self,
        conn: sqlite3.Connection,
        *,
        response_id: str,
        previous_status: Optional[str],
        new_status: str,
        actor: str,
        auth_principal: str,
        reason: Optional[str],
        details: Any,
        occurred_at: str,
    ) -> None:
        conn.execute(
            """
            INSERT INTO response_action_history (
                response_id, previous_status, new_status, actor,
                auth_principal, reason, details_json, occurred_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                response_id,
                previous_status,
                new_status,
                actor,
                auth_principal,
                reason,
                _to_json_opt(details),
                occurred_at,
            ),
        )

    def _fetch_detail_on_conn(
        self, conn: sqlite3.Connection, response_id: str
    ) -> Optional[Dict[str, Any]]:
        row = conn.execute(
            "SELECT * FROM response_actions WHERE response_id = ?",
            (response_id,),
        ).fetchone()
        if row is None:
            return None

        hist_rows = conn.execute(
            """
            SELECT history_id, response_id, previous_status, new_status,
                   actor, auth_principal, reason, details_json, occurred_at
            FROM response_action_history
            WHERE response_id = ?
            ORDER BY occurred_at ASC, history_id ASC
            """,
            (response_id,),
        ).fetchall()
        appr_rows = conn.execute(
            """
            SELECT approval_id, response_id, decision, approver,
                   auth_principal, reason, decided_at
            FROM response_approvals
            WHERE response_id = ?
            ORDER BY decided_at ASC, approval_id ASC
            """,
            (response_id,),
        ).fetchall()

        detail = _row_to_summary(row)
        detail["history"] = [
            {
                "history_id": int(h["history_id"]),
                "response_id": h["response_id"],
                "previous_status": h["previous_status"],
                "new_status": h["new_status"],
                "actor": h["actor"],
                "auth_principal": h["auth_principal"],
                "reason": h["reason"],
                "details": _from_json_opt(h["details_json"]),
                "occurred_at": h["occurred_at"],
            }
            for h in hist_rows
        ]
        detail["approvals"] = [
            {
                "approval_id": int(a["approval_id"]),
                "response_id": a["response_id"],
                "decision": a["decision"],
                "approver": a["approver"],
                "auth_principal": a["auth_principal"],
                "reason": a["reason"],
                "decided_at": a["decided_at"],
            }
            for a in appr_rows
        ]
        return detail

    # --- Create / List / Get ---

    def create_request(
        self,
        *,
        action_id: str,
        incident_id: Optional[str],
        alert_identity: Optional[str],
        parameters: Dict[str, Any],
        requested_by: str,
        auth_principal: str,
        reason: str,
        target_asset_id: Optional[str] = None,
        run_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        definition = get_action_definition(action_id)
        if definition is None:
            raise UnknownActionError(f"Unsupported response action: {action_id!r}")

        validated_params = validate_action_parameters(definition, parameters)
        now = utc_now_iso()
        response_id = _new_response_id()

        conn = open_connection(self.db_path)
        try:
            with conn:
                if incident_id is not None:
                    inc = conn.execute(
                        "SELECT incident_id FROM incidents WHERE incident_id = ?",
                        (incident_id,),
                    ).fetchone()
                    if inc is None:
                        raise TargetNotFoundError(f"Incident not found: {incident_id}")
                if alert_identity is not None:
                    al = conn.execute(
                        "SELECT alert_identity FROM alerts WHERE alert_identity = ?",
                        (alert_identity,),
                    ).fetchone()
                    if al is None:
                        raise TargetNotFoundError(f"Alert not found: {alert_identity}")

                effective_run_id = run_id
                if target_asset_id is not None:
                    try:
                        asset_row = assert_asset_compatible_for_action_on_conn(
                            conn,
                            asset_id=target_asset_id,
                            action_id=definition.action_id,
                        )
                    except AssetNotFoundError as exc:
                        raise TargetNotFoundError(str(exc)) from exc
                    if effective_run_id is None and asset_row["run_id"] is not None:
                        effective_run_id = str(asset_row["run_id"])

                if effective_run_id is not None:
                    run_row = conn.execute(
                        "SELECT run_id FROM simulation_runs WHERE run_id = ?",
                        (effective_run_id,),
                    ).fetchone()
                    if run_row is None:
                        raise TargetNotFoundError(f"Simulation run not found: {effective_run_id}")

                conn.execute(
                    """
                    INSERT INTO response_actions (
                        response_id, incident_id, alert_identity,
                        target_asset_id, run_id,
                        action_id, action_name, risk_level, parameters_json,
                        status, requested_by, requested_auth_principal,
                        requested_at, request_reason, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending_approval', ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        response_id,
                        incident_id,
                        alert_identity,
                        target_asset_id,
                        effective_run_id,
                        definition.action_id,
                        definition.display_name,
                        definition.risk_level,
                        json.dumps(validated_params, ensure_ascii=False, sort_keys=True),
                        requested_by,
                        auth_principal,
                        now,
                        reason,
                        now,
                        now,
                    ),
                )
                self._append_history(
                    conn,
                    response_id=response_id,
                    previous_status=None,
                    new_status=ResponseStatus.PENDING_APPROVAL.value,
                    actor=requested_by,
                    auth_principal=auth_principal,
                    reason=reason,
                    details={
                        "action_id": definition.action_id,
                        "action_name": definition.display_name,
                        "risk_level": definition.risk_level,
                        "parameters": validated_params,
                        "simulation_only": True,
                    },
                    occurred_at=now,
                )
                if incident_id is not None:
                    append_audit_event(
                        conn,
                        incident_id=incident_id,
                        action="response_requested",
                        actor=requested_by,
                        entity_type="response",
                        entity_id=response_id,
                        previous_value=None,
                        new_value={
                            "response_id": response_id,
                            "action_id": definition.action_id,
                            "action_name": definition.display_name,
                            "risk_level": definition.risk_level,
                            "status": ResponseStatus.PENDING_APPROVAL.value,
                            "reason": reason,
                            "auth_principal": auth_principal,
                            "simulation_only": True,
                        },
                        description=(
                            f"Requested simulated response '{definition.display_name}' "
                            f"({response_id}) pending approval."
                        ),
                        occurred_at=now,
                    )
            detail = self._fetch_detail_on_conn(conn, response_id)
            assert detail is not None
            return detail
        finally:
            conn.close()

    def list_requests(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        status: Optional[ResponseStatus] = None,
        action_id: Optional[str] = None,
        incident_id: Optional[str] = None,
        alert_identity: Optional[str] = None,
        target_asset_id: Optional[str] = None,
        run_id: Optional[str] = None,
    ) -> Tuple[List[Dict[str, Any]], int]:
        clauses: List[str] = []
        params: List[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        if action_id:
            clauses.append("action_id = ?")
            params.append(action_id)
        if incident_id:
            clauses.append("incident_id = ?")
            params.append(incident_id)
        if alert_identity:
            clauses.append("alert_identity = ?")
            params.append(alert_identity)
        if target_asset_id:
            clauses.append("target_asset_id = ?")
            params.append(target_asset_id)
        if run_id:
            clauses.append("run_id = ?")
            params.append(run_id)

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        conn = open_connection(self.db_path)
        try:
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM response_actions {where_sql}", params
                ).fetchone()["cnt"]
            )
            rows = conn.execute(
                f"""
                SELECT * FROM response_actions
                {where_sql}
                ORDER BY requested_at DESC, response_id ASC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
            return [_row_to_summary(r) for r in rows], total
        finally:
            conn.close()

    def get_request(self, response_id: str) -> Dict[str, Any]:
        conn = open_connection(self.db_path)
        try:
            detail = self._fetch_detail_on_conn(conn, response_id)
            if detail is None:
                raise ResponseNotFoundError(f"Response request not found: {response_id}")
            return detail
        finally:
            conn.close()

    # --- Approval / Rejection / Cancellation ---

    def approve_request(
        self,
        response_id: str,
        *,
        approver: str,
        auth_principal: str,
        reason: str,
    ) -> Dict[str, Any]:
        now = utc_now_iso()
        conn = open_connection(self.db_path)
        try:
            with conn:
                row = conn.execute(
                    "SELECT * FROM response_actions WHERE response_id = ?",
                    (response_id,),
                ).fetchone()
                if row is None:
                    raise ResponseNotFoundError(f"Response request not found: {response_id}")

                prev = _assert_transition_allowed(row["status"], ResponseStatus.APPROVED)
                if approver.strip().lower() == str(row["requested_by"]).strip().lower():
                    raise SelfApprovalError(
                        "Separation of duties violation: the original requester cannot approve their own request."
                    )

                cur = conn.execute(
                    """
                    UPDATE response_actions
                    SET status = 'approved',
                        approved_by = ?,
                        approved_auth_principal = ?,
                        approved_at = ?,
                        updated_at = ?
                    WHERE response_id = ? AND status = 'pending_approval'
                    """,
                    (approver, auth_principal, now, now, response_id),
                )
                if cur.rowcount != 1:
                    raise InvalidTransitionError(
                        f"Response {response_id} is no longer in 'pending_approval' state."
                    )

                conn.execute(
                    """
                    INSERT INTO response_approvals (
                        response_id, decision, approver, auth_principal, reason, decided_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        response_id,
                        ApprovalDecision.APPROVED.value,
                        approver,
                        auth_principal,
                        reason,
                        now,
                    ),
                )
                self._append_history(
                    conn,
                    response_id=response_id,
                    previous_status=prev.value,
                    new_status=ResponseStatus.APPROVED.value,
                    actor=approver,
                    auth_principal=auth_principal,
                    reason=reason,
                    details={"decision": "approved", "requested_by": row["requested_by"]},
                    occurred_at=now,
                )
                if row["incident_id"] is not None:
                    append_audit_event(
                        conn,
                        incident_id=row["incident_id"],
                        action="response_approved",
                        actor=approver,
                        entity_type="response",
                        entity_id=response_id,
                        previous_value={"status": prev.value},
                        new_value={
                            "status": ResponseStatus.APPROVED.value,
                            "response_id": response_id,
                            "action_name": row["action_name"],
                            "requested_by": row["requested_by"],
                            "approver": approver,
                            "auth_principal": auth_principal,
                            "reason": reason,
                        },
                        description=(
                            f"Approved simulated response '{row['action_name']}' "
                            f"({response_id})."
                        ),
                        occurred_at=now,
                    )
            detail = self._fetch_detail_on_conn(conn, response_id)
            assert detail is not None
            return detail
        finally:
            conn.close()

    def reject_request(
        self,
        response_id: str,
        *,
        approver: str,
        auth_principal: str,
        reason: str,
    ) -> Dict[str, Any]:
        now = utc_now_iso()
        conn = open_connection(self.db_path)
        try:
            with conn:
                row = conn.execute(
                    "SELECT * FROM response_actions WHERE response_id = ?",
                    (response_id,),
                ).fetchone()
                if row is None:
                    raise ResponseNotFoundError(f"Response request not found: {response_id}")

                prev = _assert_transition_allowed(row["status"], ResponseStatus.REJECTED)
                cur = conn.execute(
                    """
                    UPDATE response_actions
                    SET status = 'rejected',
                        rejected_by = ?,
                        rejected_auth_principal = ?,
                        rejected_at = ?,
                        rejection_reason = ?,
                        updated_at = ?
                    WHERE response_id = ? AND status = 'pending_approval'
                    """,
                    (approver, auth_principal, now, reason, now, response_id),
                )
                if cur.rowcount != 1:
                    raise InvalidTransitionError(
                        f"Response {response_id} is no longer in 'pending_approval' state."
                    )

                conn.execute(
                    """
                    INSERT INTO response_approvals (
                        response_id, decision, approver, auth_principal, reason, decided_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        response_id,
                        ApprovalDecision.REJECTED.value,
                        approver,
                        auth_principal,
                        reason,
                        now,
                    ),
                )
                self._append_history(
                    conn,
                    response_id=response_id,
                    previous_status=prev.value,
                    new_status=ResponseStatus.REJECTED.value,
                    actor=approver,
                    auth_principal=auth_principal,
                    reason=reason,
                    details={"decision": "rejected"},
                    occurred_at=now,
                )
                if row["incident_id"] is not None:
                    append_audit_event(
                        conn,
                        incident_id=row["incident_id"],
                        action="response_rejected",
                        actor=approver,
                        entity_type="response",
                        entity_id=response_id,
                        previous_value={"status": prev.value},
                        new_value={
                            "status": ResponseStatus.REJECTED.value,
                            "response_id": response_id,
                            "action_name": row["action_name"],
                            "approver": approver,
                            "auth_principal": auth_principal,
                            "reason": reason,
                        },
                        description=(
                            f"Rejected simulated response '{row['action_name']}' "
                            f"({response_id}): {reason}"
                        ),
                        occurred_at=now,
                    )
            detail = self._fetch_detail_on_conn(conn, response_id)
            assert detail is not None
            return detail
        finally:
            conn.close()

    def cancel_request(
        self,
        response_id: str,
        *,
        cancelled_by: str,
        auth_principal: str,
        reason: str,
    ) -> Dict[str, Any]:
        now = utc_now_iso()
        conn = open_connection(self.db_path)
        try:
            with conn:
                row = conn.execute(
                    "SELECT * FROM response_actions WHERE response_id = ?",
                    (response_id,),
                ).fetchone()
                if row is None:
                    raise ResponseNotFoundError(f"Response request not found: {response_id}")

                prev = _assert_transition_allowed(row["status"], ResponseStatus.CANCELLED)
                cur = conn.execute(
                    """
                    UPDATE response_actions
                    SET status = 'cancelled',
                        cancelled_by = ?,
                        cancelled_auth_principal = ?,
                        cancelled_at = ?,
                        cancellation_reason = ?,
                        updated_at = ?
                    WHERE response_id = ? AND status = 'approved'
                    """,
                    (cancelled_by, auth_principal, now, reason, now, response_id),
                )
                if cur.rowcount != 1:
                    raise InvalidTransitionError(
                        f"Response {response_id} is no longer in 'approved' state."
                    )

                self._append_history(
                    conn,
                    response_id=response_id,
                    previous_status=prev.value,
                    new_status=ResponseStatus.CANCELLED.value,
                    actor=cancelled_by,
                    auth_principal=auth_principal,
                    reason=reason,
                    details={"cancelled_by": cancelled_by},
                    occurred_at=now,
                )
                if row["incident_id"] is not None:
                    append_audit_event(
                        conn,
                        incident_id=row["incident_id"],
                        action="response_cancelled",
                        actor=cancelled_by,
                        entity_type="response",
                        entity_id=response_id,
                        previous_value={"status": prev.value},
                        new_value={
                            "status": ResponseStatus.CANCELLED.value,
                            "response_id": response_id,
                            "action_name": row["action_name"],
                            "auth_principal": auth_principal,
                            "reason": reason,
                        },
                        description=(
                            f"Cancelled approved simulated response '{row['action_name']}' "
                            f"({response_id}): {reason}"
                        ),
                        occurred_at=now,
                    )
            detail = self._fetch_detail_on_conn(conn, response_id)
            assert detail is not None
            return detail
        finally:
            conn.close()

    # --- Concurrency-Safe Synchronous Simulation Execution ---

    def execute_request(
        self,
        response_id: str,
        *,
        executed_by: str,
        auth_principal: str,
    ) -> Dict[str, Any]:
        """Claim an approved response atomically and run its local simulation ONCE.

        Uses `BEGIN IMMEDIATE` + conditional `UPDATE ... WHERE status = 'approved'`
        so concurrent callers on independent SQLite connections cannot both execute.
        """
        started_at = utc_now_iso()
        conn = open_connection(self.db_path)
        conn.isolation_level = None  # Explicit BEGIN IMMEDIATE control
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM response_actions WHERE response_id = ?",
                (response_id,),
            ).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                raise ResponseNotFoundError(f"Response request not found: {response_id}")

            cur_status = ResponseStatus(row["status"])
            if cur_status != ResponseStatus.APPROVED:
                conn.execute("ROLLBACK")
                raise InvalidTransitionError(
                    f"Cannot execute response in status '{cur_status.value}'; only 'approved' requests can execute."
                )

            claim = conn.execute(
                """
                UPDATE response_actions
                SET status = 'executing',
                    executed_by = ?,
                    executed_auth_principal = ?,
                    executed_at = ?,
                    updated_at = ?
                WHERE response_id = ? AND status = 'approved'
                """,
                (executed_by, auth_principal, started_at, started_at, response_id),
            )
            if claim.rowcount != 1:
                conn.execute("ROLLBACK")
                raise InvalidTransitionError(
                    f"Response {response_id} was already claimed by another execution."
                )

            self._append_history(
                conn,
                response_id=response_id,
                previous_status=ResponseStatus.APPROVED.value,
                new_status=ResponseStatus.EXECUTING.value,
                actor=executed_by,
                auth_principal=auth_principal,
                reason="Started deterministic local simulation.",
                details={"simulation": True},
                occurred_at=started_at,
            )
            if row["incident_id"] is not None:
                append_audit_event(
                    conn,
                    incident_id=row["incident_id"],
                    action="response_execution_started",
                    actor=executed_by,
                    entity_type="response",
                    entity_id=response_id,
                    previous_value={"status": ResponseStatus.APPROVED.value},
                    new_value={
                        "status": ResponseStatus.EXECUTING.value,
                        "response_id": response_id,
                        "action_name": row["action_name"],
                        "auth_principal": auth_principal,
                        "simulation": True,
                    },
                    description=(
                        f"Started simulated execution of '{row['action_name']}' "
                        f"({response_id})."
                    ),
                    occurred_at=started_at,
                )
            conn.execute("COMMIT")

            action_id = row["action_id"]
            action_name = row["action_name"]
            incident_id = row["incident_id"]
            target_asset_id = row["target_asset_id"]
            parameters = json.loads(row["parameters_json"])
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            conn.close()
            raise

        # Phase 2: run pure-Python simulation outside the SQLite write lock.
        sim_result: Optional[Dict[str, Any]] = None
        safe_error: Optional[str] = None
        try:
            sim_result = self._simulation_runner(action_id, parameters)
            # Enforce invariants on runner output even if mocked in tests.
            sim_result = dict(sim_result)
            sim_result["simulation"] = True
            sim_result["real_endpoint_modified"] = False
        except (SimulationValidationError, SimulationExecutionError) as exc:
            safe_error = str(exc)
        except Exception:
            # Never leak internal tracebacks or secrets in API responses.
            safe_error = "Simulation handler failed unexpectedly."

        finished_at = utc_now_iso()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if safe_error is None and sim_result is not None:
                if target_asset_id is not None:
                    asset_effect = self._asset_effect_applier(
                        conn,
                        asset_id=target_asset_id,
                        action_id=action_id,
                        response_id=response_id,
                        actor=executed_by,
                        auth_principal=auth_principal,
                        details={"parameters": parameters},
                        occurred_at=finished_at,
                    )
                    sim_result["asset_effect"] = asset_effect
                conn.execute(
                    """
                    UPDATE response_actions
                    SET status = 'completed',
                        completed_at = ?,
                        simulation_result_json = ?,
                        error_message = NULL,
                        updated_at = ?
                    WHERE response_id = ? AND status = 'executing'
                    """,
                    (finished_at, json.dumps(sim_result, ensure_ascii=False, sort_keys=True), finished_at, response_id),
                )
                self._append_history(
                    conn,
                    response_id=response_id,
                    previous_status=ResponseStatus.EXECUTING.value,
                    new_status=ResponseStatus.COMPLETED.value,
                    actor=executed_by,
                    auth_principal=auth_principal,
                    reason=sim_result.get("message", "Simulation completed."),
                    details=sim_result,
                    occurred_at=finished_at,
                )
                if incident_id is not None:
                    append_audit_event(
                        conn,
                        incident_id=incident_id,
                        action="response_execution_completed",
                        actor=executed_by,
                        entity_type="response",
                        entity_id=response_id,
                        previous_value={"status": ResponseStatus.EXECUTING.value},
                        new_value={
                            "status": ResponseStatus.COMPLETED.value,
                            "response_id": response_id,
                            "action_name": action_name,
                            "auth_principal": auth_principal,
                            "simulation_result": sim_result,
                        },
                        description=(
                            f"Completed simulated execution of '{action_name}' "
                            f"({response_id}). No real endpoint was modified."
                        ),
                        occurred_at=finished_at,
                    )
            else:
                conn.execute(
                    """
                    UPDATE response_actions
                    SET status = 'failed',
                        completed_at = ?,
                        error_message = ?,
                        updated_at = ?
                    WHERE response_id = ? AND status = 'executing'
                    """,
                    (finished_at, safe_error, finished_at, response_id),
                )
                self._append_history(
                    conn,
                    response_id=response_id,
                    previous_status=ResponseStatus.EXECUTING.value,
                    new_status=ResponseStatus.FAILED.value,
                    actor=executed_by,
                    auth_principal=auth_principal,
                    reason=safe_error,
                    details={"error_message": safe_error, "simulation": True},
                    occurred_at=finished_at,
                )
                if incident_id is not None:
                    append_audit_event(
                        conn,
                        incident_id=incident_id,
                        action="response_execution_failed",
                        actor=executed_by,
                        entity_type="response",
                        entity_id=response_id,
                        previous_value={"status": ResponseStatus.EXECUTING.value},
                        new_value={
                            "status": ResponseStatus.FAILED.value,
                            "response_id": response_id,
                            "action_name": action_name,
                            "auth_principal": auth_principal,
                            "error_message": safe_error,
                        },
                        description=(
                            f"Simulated execution of '{action_name}' "
                            f"({response_id}) failed: {safe_error}"
                        ),
                        occurred_at=finished_at,
                    )
            conn.execute("COMMIT")
            detail = self._fetch_detail_on_conn(conn, response_id)
            assert detail is not None
            return detail
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()
