"""Safe live verification of Phase 4D Migration 4 on data/soar.db.

Applies additive Migration 4 (idempotently), verifies all Phase 3/4A/4B/4C
tables and records remain intact, verifies append-only triggers exist, and
computes a SHA-256 digest of all `alerts.raw_json` rows without creating any
test records on the live database.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.api.app import create_app
from wazuh_soar.api.config import APIConfig
from wazuh_soar.api.database import get_schema_version

DB_PATH = PROJECT_ROOT / "data" / "soar.db"


def main() -> None:
    # Digest raw_json BEFORE Migration 4
    conn0 = sqlite3.connect(str(DB_PATH))
    try:
        before_rows = conn0.execute(
            "SELECT alert_identity, raw_json FROM alerts ORDER BY alert_identity"
        ).fetchall()
    finally:
        conn0.close()
    h_before = hashlib.sha256()
    for ident, raw in before_rows:
        h_before.update(ident.encode("utf-8"))
        h_before.update(raw.encode("utf-8"))

    cfg = APIConfig(
        host="127.0.0.1",
        port=8000,
        db_path=DB_PATH,
        api_key=secrets.token_urlsafe(24),
        cors_origins=["http://localhost:5173"],
        env_path=PROJECT_ROOT / ".env",
    )

    # Run create_app() twice to confirm Migration 4 is idempotent.
    create_app(cfg)
    create_app(cfg)

    version = get_schema_version(DB_PATH)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    try:
        after_rows = conn.execute(
            "SELECT alert_identity, raw_json FROM alerts ORDER BY alert_identity"
        ).fetchall()
        h_after = hashlib.sha256()
        for r in after_rows:
            h_after.update(r["alert_identity"].encode("utf-8"))
            h_after.update(r["raw_json"].encode("utf-8"))

        migrations = [
            dict(r)
            for r in conn.execute(
                "SELECT version, name, applied_at FROM schema_migrations ORDER BY version"
            ).fetchall()
        ]
        triggers = [
            r["name"]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name"
            ).fetchall()
        ]
        counts = {
            tbl: conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
            for tbl in (
                "alerts",
                "alert_status_history",
                "poll_checkpoints",
                "incidents",
                "incident_alerts",
                "incident_notes",
                "incident_note_history",
                "incident_findings",
                "incident_audit_log",
                "response_actions",
                "response_action_history",
                "response_approvals",
            )
        }
    finally:
        conn.close()

    print(
        json.dumps(
            {
                "schema_version": version,
                "migrations": migrations,
                "triggers": triggers,
                "raw_json_sha256_before": h_before.hexdigest(),
                "raw_json_sha256_after": h_after.hexdigest(),
                "raw_json_unchanged": h_before.hexdigest() == h_after.hexdigest(),
                "table_counts": counts,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
