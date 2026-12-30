"""Safe, additive SQLite schema migration helper for the SOAR backend.

Preserves all existing Phase 3 tables (`alerts`, `poll_checkpoints`) and data
without executing any DROP TABLE or destructive ALTER TABLE statements.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Tuple, Union

MIGRATIONS: List[Tuple[int, str, str]] = [
    (
        1,
        "phase4a_status_history",
        """
        CREATE TABLE IF NOT EXISTS alert_status_history (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_identity  TEXT NOT NULL,
            previous_status TEXT,
            new_status      TEXT NOT NULL,
            changed_by      TEXT NOT NULL,
            reason          TEXT,
            changed_at      TEXT NOT NULL,
            FOREIGN KEY (alert_identity) REFERENCES alerts(alert_identity)
        );

        CREATE INDEX IF NOT EXISTS idx_alert_status_history_alert
            ON alert_status_history(alert_identity, changed_at);
        """,
    ),
    (
        2,
        "phase4b_incidents_and_links",
        """
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id     TEXT PRIMARY KEY,
            title           TEXT NOT NULL,
            description     TEXT,
            severity        TEXT NOT NULL DEFAULT 'medium',
            priority        TEXT NOT NULL DEFAULT 'p3',
            status          TEXT NOT NULL DEFAULT 'new',
            classification  TEXT NOT NULL DEFAULT 'unclassified',
            created_at      TEXT NOT NULL,
            updated_at      TEXT NOT NULL,
            created_by      TEXT NOT NULL,
            assigned_to     TEXT,
            resolved_at     TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
        CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity);
        CREATE INDEX IF NOT EXISTS idx_incidents_priority ON incidents(priority);
        CREATE INDEX IF NOT EXISTS idx_incidents_created_at ON incidents(created_at);

        CREATE TABLE IF NOT EXISTS incident_alerts (
            incident_id       TEXT NOT NULL,
            alert_identity    TEXT NOT NULL,
            added_at          TEXT NOT NULL,
            added_by          TEXT NOT NULL,
            reason            TEXT NOT NULL,
            correlation_rule  TEXT,
            PRIMARY KEY (incident_id, alert_identity),
            FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE,
            FOREIGN KEY (alert_identity) REFERENCES alerts(alert_identity)
        );

        CREATE INDEX IF NOT EXISTS idx_incident_alerts_alert
            ON incident_alerts(alert_identity);
        """,
    ),
    (
        3,
        "phase4c_investigation_workspace",
        """
        CREATE TABLE IF NOT EXISTS incident_notes (
            note_id         TEXT PRIMARY KEY,
            incident_id     TEXT NOT NULL,
            author          TEXT NOT NULL,
            content         TEXT NOT NULL,
            is_deleted      INTEGER NOT NULL DEFAULT 0 CHECK (is_deleted IN (0, 1)),
            deleted_at      TEXT,
            deleted_by      TEXT,
            created_at      TEXT NOT NULL,
            updated_at      TEXT NOT NULL,
            FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_incident_notes_incident
            ON incident_notes(incident_id, created_at);

        CREATE TABLE IF NOT EXISTS incident_note_history (
            history_id       INTEGER PRIMARY KEY AUTOINCREMENT,
            note_id          TEXT NOT NULL,
            incident_id      TEXT NOT NULL,
            version          INTEGER NOT NULL,
            previous_content TEXT,
            new_content      TEXT NOT NULL,
            edited_by        TEXT NOT NULL,
            change_type      TEXT NOT NULL CHECK (change_type IN ('created', 'updated', 'soft_deleted')),
            changed_at       TEXT NOT NULL,
            FOREIGN KEY (note_id) REFERENCES incident_notes(note_id) ON DELETE CASCADE,
            FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_incident_note_history_note
            ON incident_note_history(note_id, version);

        CREATE TABLE IF NOT EXISTS incident_findings (
            finding_id      TEXT PRIMARY KEY,
            incident_id     TEXT NOT NULL,
            analyst         TEXT NOT NULL,
            finding_type    TEXT NOT NULL CHECK (
                finding_type IN (
                    'observation',
                    'hypothesis',
                    'confirmed_evidence',
                    'benign_explanation',
                    'conclusion'
                )
            ),
            title           TEXT NOT NULL,
            description     TEXT NOT NULL,
            confidence      TEXT NOT NULL CHECK (confidence IN ('low', 'medium', 'high')),
            created_at      TEXT NOT NULL,
            updated_at      TEXT NOT NULL,
            FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_incident_findings_incident
            ON incident_findings(incident_id, created_at);

        CREATE TABLE IF NOT EXISTS incident_audit_log (
            audit_id            INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id         TEXT NOT NULL,
            action              TEXT NOT NULL,
            actor               TEXT NOT NULL,
            entity_type         TEXT,
            entity_id           TEXT,
            previous_value_json TEXT,
            new_value_json      TEXT,
            description         TEXT NOT NULL,
            occurred_at         TEXT NOT NULL,
            FOREIGN KEY (incident_id) REFERENCES incidents(incident_id)
        );

        CREATE INDEX IF NOT EXISTS idx_incident_audit_log_incident
            ON incident_audit_log(incident_id, occurred_at, audit_id);

        CREATE TRIGGER IF NOT EXISTS trg_incident_audit_log_no_update
        BEFORE UPDATE ON incident_audit_log
        BEGIN
            SELECT RAISE(ABORT, 'incident_audit_log is append-only');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_incident_audit_log_no_delete
        BEFORE DELETE ON incident_audit_log
        BEGIN
            SELECT RAISE(ABORT, 'incident_audit_log is append-only');
        END;
        """,
    ),
    (
        4,
        "phase4d_response_orchestration",
        """
        CREATE TABLE IF NOT EXISTS response_actions (
            response_id                 TEXT PRIMARY KEY,
            incident_id                 TEXT,
            alert_identity              TEXT,
            action_id                   TEXT NOT NULL,
            action_name                 TEXT NOT NULL,
            risk_level                  TEXT NOT NULL CHECK (risk_level IN ('low', 'medium', 'high', 'critical')),
            parameters_json             TEXT NOT NULL DEFAULT '{}',
            status                      TEXT NOT NULL CHECK (
                status IN (
                    'pending_approval',
                    'approved',
                    'rejected',
                    'cancelled',
                    'executing',
                    'completed',
                    'failed'
                )
            ),
            requested_by                TEXT NOT NULL,
            requested_auth_principal    TEXT NOT NULL,
            requested_at                TEXT NOT NULL,
            request_reason              TEXT NOT NULL,
            approved_by                 TEXT,
            approved_auth_principal     TEXT,
            approved_at                 TEXT,
            rejected_by                 TEXT,
            rejected_auth_principal     TEXT,
            rejected_at                 TEXT,
            rejection_reason            TEXT,
            cancelled_by                TEXT,
            cancelled_auth_principal    TEXT,
            cancelled_at                TEXT,
            cancellation_reason         TEXT,
            executed_by                 TEXT,
            executed_auth_principal     TEXT,
            executed_at                 TEXT,
            completed_at                TEXT,
            simulation_result_json      TEXT,
            error_message               TEXT,
            created_at                  TEXT NOT NULL,
            updated_at                  TEXT NOT NULL,
            CHECK (incident_id IS NOT NULL OR alert_identity IS NOT NULL),
            FOREIGN KEY (incident_id) REFERENCES incidents(incident_id)
        );

        CREATE INDEX IF NOT EXISTS idx_response_actions_incident
            ON response_actions(incident_id, created_at);
        CREATE INDEX IF NOT EXISTS idx_response_actions_alert
            ON response_actions(alert_identity, created_at);
        CREATE INDEX IF NOT EXISTS idx_response_actions_status
            ON response_actions(status, requested_at);

        CREATE TABLE IF NOT EXISTS response_action_history (
            history_id      INTEGER PRIMARY KEY AUTOINCREMENT,
            response_id     TEXT NOT NULL,
            previous_status TEXT,
            new_status      TEXT NOT NULL,
            actor           TEXT NOT NULL,
            auth_principal  TEXT NOT NULL,
            reason          TEXT,
            details_json    TEXT,
            occurred_at     TEXT NOT NULL,
            FOREIGN KEY (response_id) REFERENCES response_actions(response_id)
        );

        CREATE INDEX IF NOT EXISTS idx_response_action_history_response
            ON response_action_history(response_id, occurred_at, history_id);

        CREATE TRIGGER IF NOT EXISTS trg_response_action_history_no_update
        BEFORE UPDATE ON response_action_history
        BEGIN
            SELECT RAISE(ABORT, 'response_action_history is append-only');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_response_action_history_no_delete
        BEFORE DELETE ON response_action_history
        BEGIN
            SELECT RAISE(ABORT, 'response_action_history is append-only');
        END;

        CREATE TABLE IF NOT EXISTS response_approvals (
            approval_id     INTEGER PRIMARY KEY AUTOINCREMENT,
            response_id     TEXT NOT NULL,
            decision        TEXT NOT NULL CHECK (decision IN ('approved', 'rejected')),
            approver        TEXT NOT NULL,
            auth_principal  TEXT NOT NULL,
            reason          TEXT NOT NULL,
            decided_at      TEXT NOT NULL,
            FOREIGN KEY (response_id) REFERENCES response_actions(response_id)
        );

        CREATE INDEX IF NOT EXISTS idx_response_approvals_response
            ON response_approvals(response_id, decided_at, approval_id);

        CREATE TRIGGER IF NOT EXISTS trg_response_approvals_no_update
        BEFORE UPDATE ON response_approvals
        BEGIN
            SELECT RAISE(ABORT, 'response_approvals is append-only');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_response_approvals_no_delete
        BEFORE DELETE ON response_approvals
        BEGIN
            SELECT RAISE(ABORT, 'response_approvals is append-only');
        END;
        """,
    ),
    (
        5,
        "e1_simulation_runs_and_provenance",
        """
        CREATE TABLE IF NOT EXISTS simulation_runs (
            run_id              TEXT PRIMARY KEY,
            run_type            TEXT NOT NULL CHECK (run_type IN ('historical_replay', 'synthetic_simulation')),
            source_ref_id       TEXT NOT NULL,
            source_name         TEXT NOT NULL,
            simulated_host      TEXT,
            config_json         TEXT NOT NULL DEFAULT '{}',
            status              TEXT NOT NULL CHECK (
                status IN (
                    'queued',
                    'running',
                    'paused',
                    'stopped',
                    'completed',
                    'partial_failure',
                    'failed'
                )
            ),
            created_by          TEXT NOT NULL,
            auth_principal      TEXT NOT NULL,
            planned_events      INTEGER NOT NULL DEFAULT 0,
            generated_events    INTEGER NOT NULL DEFAULT 0,
            delivered_events    INTEGER NOT NULL DEFAULT 0,
            skipped_duplicates  INTEGER NOT NULL DEFAULT 0,
            failed_events       INTEGER NOT NULL DEFAULT 0,
            error_summary       TEXT,
            started_at          TEXT NOT NULL,
            ended_at            TEXT,
            updated_at          TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_simulation_runs_type_started
            ON simulation_runs(run_type, started_at);
        CREATE INDEX IF NOT EXISTS idx_simulation_runs_status_started
            ON simulation_runs(status, started_at);
        CREATE INDEX IF NOT EXISTS idx_simulation_runs_source_ref
            ON simulation_runs(source_ref_id);

        CREATE TABLE IF NOT EXISTS generated_telemetry (
            telemetry_id        TEXT PRIMARY KEY,
            run_id              TEXT NOT NULL,
            event_seq           INTEGER NOT NULL,
            event_fingerprint   TEXT NOT NULL,
            event_id            TEXT,
            event_timestamp     TEXT,
            generated_at        TEXT NOT NULL,
            source_computer     TEXT,
            delivery_status     TEXT NOT NULL CHECK (
                delivery_status IN ('pending', 'delivered', 'skipped_duplicate', 'failed')
            ),
            delivery_error      TEXT,
            payload_json        TEXT NOT NULL,
            UNIQUE (run_id, event_seq),
            FOREIGN KEY (run_id) REFERENCES simulation_runs(run_id)
        );

        CREATE INDEX IF NOT EXISTS idx_generated_telemetry_fingerprint
            ON generated_telemetry(event_fingerprint);
        CREATE INDEX IF NOT EXISTS idx_generated_telemetry_run_status
            ON generated_telemetry(run_id, delivery_status);
        """,
    ),
    (
        6,
        "e4_simulated_asset_inventory",
        """
        CREATE TABLE IF NOT EXISTS simulated_assets (
            asset_id        TEXT PRIMARY KEY,
            asset_type      TEXT NOT NULL CHECK (
                asset_type IN ('host', 'user', 'process', 'file', 'ip')
            ),
            asset_key       TEXT NOT NULL,
            scope_key       TEXT NOT NULL DEFAULT 'manual',
            display_name    TEXT NOT NULL,
            run_id          TEXT,
            host_asset_id   TEXT,
            status          TEXT NOT NULL CHECK (
                status IN (
                    'active',
                    'isolated',
                    'disabled',
                    'terminated',
                    'quarantined',
                    'blocked',
                    'forensics_collected'
                )
            ),
            attributes_json TEXT NOT NULL DEFAULT '{}',
            is_simulated    INTEGER NOT NULL DEFAULT 1 CHECK (is_simulated = 1),
            created_at      TEXT NOT NULL,
            updated_at      TEXT NOT NULL,
            UNIQUE (asset_type, asset_key, scope_key),
            FOREIGN KEY (run_id) REFERENCES simulation_runs(run_id),
            FOREIGN KEY (host_asset_id) REFERENCES simulated_assets(asset_id)
        );

        CREATE INDEX IF NOT EXISTS idx_simulated_assets_type_status
            ON simulated_assets(asset_type, status);
        CREATE INDEX IF NOT EXISTS idx_simulated_assets_run_id
            ON simulated_assets(run_id);
        CREATE INDEX IF NOT EXISTS idx_simulated_assets_host_id
            ON simulated_assets(host_asset_id);

        CREATE TABLE IF NOT EXISTS simulated_asset_events (
            event_id        INTEGER PRIMARY KEY AUTOINCREMENT,
            asset_id        TEXT NOT NULL,
            response_id     TEXT,
            run_id          TEXT,
            previous_status TEXT,
            new_status      TEXT NOT NULL,
            action_type     TEXT NOT NULL,
            actor           TEXT NOT NULL,
            auth_principal  TEXT NOT NULL,
            details_json    TEXT,
            occurred_at     TEXT NOT NULL,
            FOREIGN KEY (asset_id) REFERENCES simulated_assets(asset_id),
            FOREIGN KEY (response_id) REFERENCES response_actions(response_id)
        );

        CREATE INDEX IF NOT EXISTS idx_simulated_asset_events_asset
            ON simulated_asset_events(asset_id, occurred_at, event_id);
        CREATE INDEX IF NOT EXISTS idx_simulated_asset_events_response
            ON simulated_asset_events(response_id);

        CREATE TRIGGER IF NOT EXISTS trg_simulated_asset_events_no_update
        BEFORE UPDATE ON simulated_asset_events
        BEGIN
            SELECT RAISE(ABORT, 'simulated_asset_events is append-only');
        END;

        CREATE TRIGGER IF NOT EXISTS trg_simulated_asset_events_no_delete
        BEFORE DELETE ON simulated_asset_events
        BEGIN
            SELECT RAISE(ABORT, 'simulated_asset_events is append-only');
        END;
        """,
    ),
]

_RESPONSE_ASSET_COLUMNS: List[Tuple[str, str]] = [
    ("target_asset_id", "TEXT"),
    ("run_id", "TEXT"),
]

_RESPONSE_ASSET_INDEXES_SQL = """
CREATE INDEX IF NOT EXISTS idx_response_actions_target_asset ON response_actions(target_asset_id);
CREATE INDEX IF NOT EXISTS idx_response_actions_run_id ON response_actions(run_id);
"""

_ALERT_PROVENANCE_COLUMNS: List[Tuple[str, str]] = [
    ("run_id", "TEXT"),
    ("source_mode", "TEXT"),
    ("source_ref_id", "TEXT"),
    ("event_fingerprint", "TEXT"),
]

_ALERT_PROVENANCE_INDEXES_SQL = """
CREATE INDEX IF NOT EXISTS idx_alerts_run_id ON alerts(run_id);
CREATE INDEX IF NOT EXISTS idx_alerts_source_mode ON alerts(source_mode);
CREATE INDEX IF NOT EXISTS idx_alerts_event_fingerprint ON alerts(event_fingerprint);
"""

_MIGRATIONS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version     INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    applied_at  TEXT NOT NULL
);
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def open_connection(db_path: Union[str, Path]) -> sqlite3.Connection:
    """Open a SQLite connection configured for FastAPI request handling."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def _ensure_alert_provenance_columns(conn: sqlite3.Connection) -> None:
    """Add nullable Phase E1 provenance columns to `alerts` idempotently.

    Existing alerts retain NULL values wherever origin cannot be established.
    Never drops, recreates, or rewrites `alert_identity` (`_index::_id`) or `raw_json`.
    """
    existing = {
        str(row["name"])
        for row in conn.execute("PRAGMA table_info(alerts)").fetchall()
    }
    for col_name, col_type in _ALERT_PROVENANCE_COLUMNS:
        if col_name not in existing:
            conn.execute(f"ALTER TABLE alerts ADD COLUMN {col_name} {col_type}")
    conn.executescript(_ALERT_PROVENANCE_INDEXES_SQL)


def _ensure_response_asset_columns(conn: sqlite3.Connection) -> None:
    """Add nullable Phase E4 asset/run linkage columns to `response_actions` idempotently."""
    tables = {
        str(row["name"])
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }
    if "response_actions" not in tables:
        return
    existing = {
        str(row["name"])
        for row in conn.execute("PRAGMA table_info(response_actions)").fetchall()
    }
    for col_name, col_type in _RESPONSE_ASSET_COLUMNS:
        if col_name not in existing:
            conn.execute(f"ALTER TABLE response_actions ADD COLUMN {col_name} {col_type}")
    conn.executescript(_RESPONSE_ASSET_INDEXES_SQL)


def run_safe_migrations(db_path: Union[str, Path]) -> int:
    """Ensure base Phase 3 tables exist and apply pending additive migrations.

    Returns the latest applied migration version number.
    """
    from wazuh_soar.integration.storage import SCHEMA_SQL

    conn = open_connection(db_path)
    try:
        with conn:
            conn.executescript(SCHEMA_SQL)
            # Ensure provenance columns exist on pre-existing Phase 3/4 `alerts` tables
            # before executing any index referencing them.
            _ensure_alert_provenance_columns(conn)
            conn.executescript(_MIGRATIONS_TABLE_SQL)

        applied = {
            int(row["version"])
            for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
        }

        latest = max(applied) if applied else 0
        for version, name, sql in MIGRATIONS:
            if version in applied:
                continue
            with conn:
                conn.executescript(sql)
                conn.execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                    (version, name, _utc_now_iso()),
                )
            latest = max(latest, version)
        # Ensure additive Phase E4 linkage columns exist on `response_actions`
        # after Migration 4 has created the table (and idempotently on existing DBs).
        with conn:
            _ensure_response_asset_columns(conn)
        return latest
    finally:
        conn.close()


def get_schema_version(db_path: Union[str, Path]) -> int:
    """Read the highest applied migration version."""
    conn = open_connection(db_path)
    try:
        row = conn.execute(
            "SELECT MAX(version) AS v FROM schema_migrations"
        ).fetchone()
        return int(row["v"]) if row and row["v"] is not None else 0
    finally:
        conn.close()
