"""Safe live verification of Phase E1 Migration 5 and Wazuh JSON decoder compatibility.

1. Applies additive Migration 5 to live `data/soar.db` (idempotently).
2. Confirms all 17 existing alerts retain NULL provenance & identical `raw_json` SHA-256.
3. Confirms `GET /api/v1/health` reports `app.version` (`0.4.0d`) cleanly.
4. Prints a sample synthetic Sysmon JSONL event with `soar_provenance` for optional
   `wazuh-logtest` verification (does NOT write to live `ingest/sysmon_replay.jsonl`).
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
from wazuh_soar.telemetry import (
    build_provenance_envelope,
    compute_event_fingerprint,
    generate_run_hostname,
    generate_run_id,
)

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


def main() -> None:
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
        migrations = [
            dict(r)
            for r in conn.execute(
                "SELECT version, name, applied_at FROM schema_migrations ORDER BY version"
            ).fetchall()
        ]
        alert_cols = [r["name"] for r in conn.execute("PRAGMA table_info(alerts)").fetchall()]
        null_prov = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE run_id IS NULL AND source_mode IS NULL AND source_ref_id IS NULL AND event_fingerprint IS NULL"
        ).fetchone()[0]
        total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        counts = {
            tbl: conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
            for tbl in ("simulation_runs", "generated_telemetry", "incidents", "response_actions")
        }
    finally:
        conn.close()

    client = TestClient(app)
    health = client.get("/api/v1/health").json()

    rid = generate_run_id()
    host = generate_run_hostname(rid)
    win = {
        "system": {
            "providerName": "Microsoft-Windows-Sysmon",
            "eventID": "10",
            "systemTime": "2026-12-30T04:30:00.0000000Z",
            "eventRecordID": "900001",
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "computer": host,
            "securityUserID": "S-1-5-18",
        },
        "eventdata": {
            "sourceImage": r"C:\Tools\procdump64.exe",
            "targetImage": r"C:\Windows\system32\lsass.exe",
            "grantedAccess": "0x1fffff",
            "callTrace": r"C:\Windows\SYSTEM32\dbgcore.dll+1234",
        },
    }
    sample_synthetic = {
        "win": win,
        "soar_provenance": build_provenance_envelope(
            run_id=rid,
            mode="synthetic_simulation",
            source_ref_id="syn_lsass_procdump_smoke",
            event_seq=1,
            synthetic=True,
            fingerprint=compute_event_fingerprint(win),
            simulated_host=host,
        ),
    }

    print(
        json.dumps(
            {
                "schema_version": get_schema_version(DB_PATH),
                "migrations": migrations,
                "new_alert_columns_present": all(
                    c in alert_cols
                    for c in ("run_id", "source_mode", "source_ref_id", "event_fingerprint")
                ),
                "total_alerts": total_alerts,
                "alerts_with_null_provenance": null_prov,
                "raw_json_unchanged": before == after,
                "table_counts": counts,
                "health_reported_version": health["version"],
                "sample_synthetic_hostname": host,
                "sample_synthetic_jsonl": json.dumps(sample_synthetic),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
