"""Safe live verification of Phase E4 Migration 6 on `data/soar.db`.

Applies additive Migration 6 idempotently without adding any test assets,
incidents, or response rows, and verifies all 17 existing alerts retain
unchanged `raw_json` and `NULL` provenance.
"""

from __future__ import annotations

import hashlib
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


def _raw_digest() -> str:
    conn = sqlite3.connect(str(DB_PATH))
    try:
        rows = conn.execute(
            "SELECT alert_identity, raw_json FROM alerts ORDER BY alert_identity"
        ).fetchall()
    finally:
        conn.close()
    h = hashlib.sha256()
    for ident, raw in rows:
        h.update(ident.encode("utf-8"))
        h.update(raw.encode("utf-8"))
    return h.hexdigest()


def main() -> int:
    before = _raw_digest()
    cfg = APIConfig(
        host="127.0.0.1",
        port=8000,
        db_path=DB_PATH,
        api_key=secrets.token_urlsafe(24),
        cors_origins=["http://localhost:5173"],
        env_path=PROJECT_ROOT / ".env",
    )
    app = create_app(cfg)
    # Confirm idempotent re-run
    create_app(cfg)
    after = _raw_digest()

    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    try:
        resp_cols = [r["name"] for r in conn.execute("PRAGMA table_info(response_actions)").fetchall()]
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
                "simulation_runs",
                "generated_telemetry",
                "simulated_assets",
                "simulated_asset_events",
                "response_actions",
                "incidents",
            )
        }
        null_prov = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE run_id IS NULL AND source_mode IS NULL"
        ).fetchone()[0]
    finally:
        conn.close()

    health = TestClient(app).get("/api/v1/health").json()
    print(
        json.dumps(
            {
                "schema_version": get_schema_version(DB_PATH),
                "raw_json_unchanged": before == after,
                "alerts_null_provenance": null_prov,
                "response_new_cols_present": all(c in resp_cols for c in ("target_asset_id", "run_id")),
                "triggers_count": len(triggers),
                "asset_event_triggers": [t for t in triggers if "simulated_asset_events" in t],
                "table_counts": counts,
                "health_version": health["version"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
