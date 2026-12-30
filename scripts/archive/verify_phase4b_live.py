"""Safe live verification of Phase 4B Migration 2 and correlation suggestions.

Applies additive Migration 2 to data/soar.db (if not already applied),
verifies all Phase 3/4A records are intact, confirms zero incidents are
auto-created, and prints the live explainable correlation suggestions.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import sys
from pathlib import Path

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.api.app import create_app
from wazuh_soar.api.config import APIConfig
from wazuh_soar.api.database import get_schema_version

DB_PATH = PROJECT_ROOT / "data" / "soar.db"


def main() -> None:
    ephemeral_key = secrets.token_urlsafe(24)
    cfg = APIConfig(
        host="127.0.0.1",
        port=8000,
        db_path=DB_PATH,
        api_key=ephemeral_key,
        cors_origins=["http://localhost:5173"],
        env_path=PROJECT_ROOT / ".env",
    )

    app = create_app(cfg)
    # Re-run create_app() to verify Migration 2 is idempotent.
    create_app(cfg)

    version = get_schema_version(DB_PATH)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    try:
        migrations = [
            dict(r)
            for r in conn.execute(
                "SELECT version, name, applied_at FROM schema_migrations ORDER BY version"
            ).fetchall()
        ]
        counts = {
            "alerts": conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],
            "alert_status_history": conn.execute(
                "SELECT COUNT(*) FROM alert_status_history"
            ).fetchone()[0],
            "poll_checkpoints": conn.execute("SELECT COUNT(*) FROM poll_checkpoints").fetchone()[0],
            "incidents": conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0],
            "incident_alerts": conn.execute("SELECT COUNT(*) FROM incident_alerts").fetchone()[0],
        }
        status_dist = {
            r["status"]: r["cnt"]
            for r in conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM alerts GROUP BY status"
            ).fetchall()
        }
    finally:
        conn.close()

    client = TestClient(app)
    resp = client.post(
        "/api/v1/incidents/correlations/suggest",
        headers={"X-API-Key": ephemeral_key},
        json={"time_window_seconds": 60, "min_score": 4, "include_low_severity": False},
    )
    resp.raise_for_status()
    corr = resp.json()

    # Confirm zero incidents were auto-created by suggestion endpoint.
    inc_resp = client.get("/api/v1/incidents", headers={"X-API-Key": ephemeral_key})
    inc_resp.raise_for_status()
    inc_total = inc_resp.json()["total"]

    summary = {
        "schema_version": version,
        "migrations": migrations,
        "table_counts": counts,
        "alert_status_distribution": status_dist,
        "incidents_total_via_api": inc_total,
        "correlation_suggestions": {
            "time_window_seconds": corr["time_window_seconds"],
            "min_score": corr["min_score"],
            "alerts_evaluated": corr["alerts_evaluated"],
            "suggestions_count": corr["suggestions_count"],
            "suggestions": [
                {
                    "suggestion_id": s["suggestion_id"],
                    "suggested_title": s["suggested_title"],
                    "source_computer": s["source_computer"],
                    "event_time_start": s["event_time_start"],
                    "event_time_end": s["event_time_end"],
                    "mitre_ids": s["mitre_ids"],
                    "alert_count": len(s["alert_ids"]),
                    "alert_ids": s["alert_ids"],
                    "matched_criteria": s["matched_criteria"],
                    "auto_created_incident": s["auto_created_incident"],
                    "analyst_review_required": s["analyst_review_required"],
                }
                for s in corr["suggestions"]
            ],
        },
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
