"""SQLite persistence for normalized Wazuh alerts and polling checkpoints."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from .models import NormalizedAlert, PollCheckpoint

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS alerts (
    alert_identity      TEXT PRIMARY KEY,
    index_name          TEXT NOT NULL,
    doc_id              TEXT NOT NULL,
    rule_id             TEXT,
    rule_description    TEXT,
    rule_level          INTEGER,
    rule_groups_json    TEXT NOT NULL DEFAULT '[]',
    mitre_ids_json      TEXT NOT NULL DEFAULT '[]',
    mitre_tactics_json  TEXT NOT NULL DEFAULT '[]',
    mitre_techniques_json TEXT NOT NULL DEFAULT '[]',
    agent_id            TEXT,
    agent_name          TEXT,
    agent_ip            TEXT,
    event_timestamp     TEXT,
    ingestion_timestamp TEXT,
    indexed_timestamp   TEXT,
    source_computer     TEXT,
    event_id            TEXT,
    event_record_id     TEXT,
    channel             TEXT,
    provider_name       TEXT,
    source_image        TEXT,
    target_image        TEXT,
    granted_access      TEXT,
    decoder_name        TEXT,
    run_id              TEXT,
    source_mode         TEXT,
    source_ref_id       TEXT,
    event_fingerprint   TEXT,
    raw_json            TEXT NOT NULL,
    first_seen_at       TEXT NOT NULL,
    last_seen_at        TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'new',
    UNIQUE(index_name, doc_id)
);

CREATE INDEX IF NOT EXISTS idx_alerts_rule_level ON alerts(rule_level);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_event_ts ON alerts(event_timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_indexed_ts ON alerts(indexed_timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_agent_name ON alerts(agent_name);
CREATE INDEX IF NOT EXISTS idx_alerts_source_computer ON alerts(source_computer);

CREATE TABLE IF NOT EXISTS poll_checkpoints (
    checkpoint_name TEXT PRIMARY KEY,
    last_timestamp  TEXT,
    last_doc_id     TEXT,
    last_index_name TEXT,
    overlap_seconds INTEGER NOT NULL DEFAULT 300,
    total_polls     INTEGER NOT NULL DEFAULT 0,
    last_poll_at    TEXT
);
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class AlertStore:
    """Transactional SQLite store for deduplicated alerts and checkpoints."""

    def __init__(self, db_path: Union[str, Path]) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA foreign_keys=ON;")
        self.conn.execute("PRAGMA busy_timeout=5000;")
        self._init_schema()

    def _init_schema(self) -> None:
        with self.conn:
            self.conn.executescript(SCHEMA_SQL)
            existing_cols = {
                str(r["name"])
                for r in self.conn.execute("PRAGMA table_info(alerts)").fetchall()
            }
            for col_name in ("run_id", "source_mode", "source_ref_id", "event_fingerprint"):
                if col_name not in existing_cols:
                    self.conn.execute(f"ALTER TABLE alerts ADD COLUMN {col_name} TEXT")

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "AlertStore":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def upsert_alert(
        self,
        alert: NormalizedAlert,
        *,
        seen_at: Optional[str] = None,
    ) -> bool:
        """Persist alert inside a transaction.

        Returns True if a NEW row was inserted, False if it was a duplicate
        (in which case only `last_seen_at` is updated, preserving `first_seen_at`
        and analyst `status`).
        """
        now = seen_at or _utc_now_iso()
        with self.conn:
            return self._upsert_in_tx(alert, now)

    def upsert_alerts_batch(
        self,
        alerts: List[NormalizedAlert],
        *,
        seen_at: Optional[str] = None,
    ) -> Tuple[int, int]:
        """Persist a page of alerts atomically. Returns `(inserted, duplicates)`."""
        now = seen_at or _utc_now_iso()
        inserted = 0
        duplicates = 0
        with self.conn:
            for alert in alerts:
                if self._upsert_in_tx(alert, now):
                    inserted += 1
                else:
                    duplicates += 1
        return inserted, duplicates

    def _upsert_in_tx(self, alert: NormalizedAlert, now: str) -> bool:
        cursor = self.conn.execute(
            """
            INSERT OR IGNORE INTO alerts (
                alert_identity, index_name, doc_id,
                rule_id, rule_description, rule_level, rule_groups_json,
                mitre_ids_json, mitre_tactics_json, mitre_techniques_json,
                agent_id, agent_name, agent_ip,
                event_timestamp, ingestion_timestamp, indexed_timestamp,
                source_computer, event_id, event_record_id,
                channel, provider_name,
                source_image, target_image, granted_access,
                decoder_name, run_id, source_mode, source_ref_id, event_fingerprint,
                raw_json,
                first_seen_at, last_seen_at, status
            ) VALUES (
                ?, ?, ?,
                ?, ?, ?, ?,
                ?, ?, ?,
                ?, ?, ?,
                ?, ?, ?,
                ?, ?, ?,
                ?, ?,
                ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?,
                ?, ?, 'new'
            )
            """,
            (
                alert.alert_identity,
                alert.index_name,
                alert.doc_id,
                alert.rule_id,
                alert.rule_description,
                alert.rule_level,
                json.dumps(alert.rule_groups),
                json.dumps(alert.mitre_ids),
                json.dumps(alert.mitre_tactics),
                json.dumps(alert.mitre_techniques),
                alert.agent_id,
                alert.agent_name,
                alert.agent_ip,
                alert.event_timestamp,
                alert.ingestion_timestamp,
                alert.indexed_timestamp,
                alert.source_computer,
                alert.event_id,
                alert.event_record_id,
                alert.channel,
                alert.provider_name,
                alert.source_image,
                alert.target_image,
                alert.granted_access,
                alert.decoder_name,
                alert.run_id,
                alert.source_mode,
                alert.source_ref_id,
                alert.event_fingerprint,
                json.dumps(alert.raw_alert, ensure_ascii=False),
                now,
                now,
            ),
        )
        if cursor.rowcount == 1:
            return True

        self.conn.execute(
            "UPDATE alerts SET last_seen_at = ? WHERE alert_identity = ?",
            (now, alert.alert_identity),
        )
        return False

    def count_alerts(self) -> int:
        row = self.conn.execute("SELECT COUNT(*) AS cnt FROM alerts").fetchone()
        return int(row["cnt"])

    def list_alerts(self, *, limit: int = 100) -> List[Dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT * FROM alerts
            ORDER BY indexed_timestamp ASC, alert_identity ASC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def get_alert(self, alert_identity: str) -> Optional[Dict[str, Any]]:
        row = self.conn.execute(
            "SELECT * FROM alerts WHERE alert_identity = ?",
            (alert_identity,),
        ).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def get_checkpoint(self, checkpoint_name: str) -> Optional[PollCheckpoint]:
        row = self.conn.execute(
            "SELECT * FROM poll_checkpoints WHERE checkpoint_name = ?",
            (checkpoint_name,),
        ).fetchone()
        if row is None:
            return None
        return PollCheckpoint(
            checkpoint_name=row["checkpoint_name"],
            last_timestamp=row["last_timestamp"],
            last_doc_id=row["last_doc_id"],
            last_index_name=row["last_index_name"],
            overlap_seconds=int(row["overlap_seconds"]),
            total_polls=int(row["total_polls"]),
            last_poll_at=row["last_poll_at"],
        )

    def save_checkpoint(self, checkpoint: PollCheckpoint) -> None:
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO poll_checkpoints (
                    checkpoint_name, last_timestamp, last_doc_id, last_index_name,
                    overlap_seconds, total_polls, last_poll_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(checkpoint_name) DO UPDATE SET
                    last_timestamp = excluded.last_timestamp,
                    last_doc_id = excluded.last_doc_id,
                    last_index_name = excluded.last_index_name,
                    overlap_seconds = excluded.overlap_seconds,
                    total_polls = excluded.total_polls,
                    last_poll_at = excluded.last_poll_at
                """,
                (
                    checkpoint.checkpoint_name,
                    checkpoint.last_timestamp,
                    checkpoint.last_doc_id,
                    checkpoint.last_index_name,
                    checkpoint.overlap_seconds,
                    checkpoint.total_polls,
                    checkpoint.last_poll_at,
                ),
            )

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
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
            "raw_alert": json.loads(row["raw_json"]),
        }
