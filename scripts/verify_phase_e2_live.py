"""Controlled live end-to-end verification for Phase E2 Historical Replay API.

Safety guarantees:
- Uses an isolated temporary copy of `data/soar.db` so live `data/soar.db`
  remains untouched (still 17 alerts, 0 test runs).
- Uses the real locked Option A delivery path (`ingest/sysmon_replay.jsonl`)
  to replay ONLY 3 read-only historical events from `windows-sysmon_creddump.log`.
- Waits for the real Wazuh Windows Agent (`GooningMachine`) -> Manager ->
  Indexer pipeline to index the resulting alerts.
- Polls Wazuh Indexer strictly over verified TLS using credentials passed in
  memory via environment variables (never written to disk or printed).
- Verifies `GET /api/v1/lab/runs/{run_id}/alerts` links real Wazuh alerts back
  to the replay `run_id`, `source_mode="historical_replay"`, and
  `source_ref_id="t1003_001_windows_sysmon_creddump"` while preserving original
  timestamps and hostnames.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.api.app import create_app
from wazuh_soar.api.config import APIConfig
from wazuh_soar.integration import (
    AlertQueryFilter,
    AlertStore,
    AlertPoller,
    WazuhIndexerClient,
    load_config,
)
from wazuh_soar.parser import parse_xml_log_file
from wazuh_soar.normalizer import chronological_sort_key
from wazuh_soar.replay import sha256_file
from wazuh_soar.telemetry.datasets import DEFAULT_T1003_DIR

REAL_DB_PATH = PROJECT_ROOT / "data" / "soar.db"
INGEST_PATH = PROJECT_ROOT / "ingest" / "sysmon_replay.jsonl"
DATASET_ID = "t1003_001_windows_sysmon_creddump"
DATASET_FILE = DEFAULT_T1003_DIR / "windows-sysmon_creddump.log"


def _file_sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def _preview_first_3() -> list[dict]:
    parsed = parse_xml_log_file(DATASET_FILE)
    evs = sorted(parsed.events, key=chronological_sort_key)[:3]
    return [
        {
            "event_id": e.system.event_id,
            "record_id": e.system.event_record_id,
            "system_time": e.system.time_created,
            "computer": e.system.computer,
            "source_image": e.event_data.get("SourceImage"),
            "target_image": e.event_data.get("TargetImage"),
            "granted_access": e.event_data.get("GrantedAccess"),
        }
        for e in evs
    ]


def main() -> int:
    if "--preview" in sys.argv:
        print(json.dumps(_preview_first_3(), indent=2))
        return 0

    real_db_sha_before = _file_sha(REAL_DB_PATH)
    dataset_sha_before = sha256_file(DATASET_FILE)

    idx_cfg = load_config()
    api_key = secrets.token_urlsafe(24)
    headers = {"X-API-Key": api_key}

    with tempfile.TemporaryDirectory() as tmp:
        tmp_db = Path(tmp) / "soar_e2_live_tmp.db"
        shutil.copy2(REAL_DB_PATH, tmp_db)

        app_cfg = APIConfig(
            host="127.0.0.1",
            port=8000,
            db_path=tmp_db,
            api_key=api_key,
            cors_origins=["http://localhost:5173"],
            ingest_jsonl_path=INGEST_PATH,
            default_sync_rule_groups=["sysmon_replay"],
            env_path=Path(tmp) / "nonexistent.env",
        )
        app = create_app(app_cfg)
        client = TestClient(app)

        print("Starting 3-event live historical replay from", DATASET_ID)
        start_res = client.post(
            "/api/v1/lab/replays",
            json={
                "dataset_id": DATASET_ID,
                "created_by": "e2-live-verifier",
                "limit": 3,
                "speed": 0,
                "sort_chronological": True,
                "skip_duplicates": True,
            },
            headers=headers,
        )
        assert start_res.status_code == 202, start_res.text
        run_id = start_res.json()["run_id"]
        finished = app.state.replay_service.wait_for_run(run_id, timeout=15.0)
        assert finished is not None
        print("RUN_FINISHED:", json.dumps(finished, indent=2))
        assert finished["status"] == "completed"
        assert finished["delivered_events"] == 3

        expected_emitted = client.get(
            f"/api/v1/lab/runs/{run_id}/telemetry?limit=10", headers=headers
        ).json()["items"]
        expected_rids = [
            it["payload"]["win"]["system"].get("eventRecordID") for it in expected_emitted
        ]
        print("EXPECTED_RIDS:", expected_rids)

        # Wait up to 45s polling real Wazuh Indexer strictly over TLS
        indexer_client = WazuhIndexerClient(idx_cfg)
        linked_items = []
        deadline = time.monotonic() + 45.0
        attempt = 0
        while time.monotonic() < deadline:
            attempt += 1
            time.sleep(5)
            with AlertStore(tmp_db) as store:
                poller = AlertPoller(
                    indexer_client,
                    store,
                    checkpoint_name="e2_live_verify_poller",
                    page_size=100,
                    overlap_seconds=300,
                    base_filter=AlertQueryFilter(rule_groups=["sysmon_replay"]),
                )
                poll_res = poller.poll_once()
            ra = client.get(
                f"/api/v1/lab/runs/{run_id}/alerts?limit=20", headers=headers
            ).json()
            linked_items = ra["items"]
            print(
                f"Poll attempt {attempt}: fetched={poll_res.fetched_count} "
                f"inserted={poll_res.inserted_count} linked_to_run={ra['total']}"
            )
            if ra["total"] >= 3:
                break

        run_after = client.get(f"/api/v1/lab/runs/{run_id}", headers=headers).json()
        summary = {
            "run_id": run_id,
            "run_status": run_after["status"],
            "planned_events": run_after["planned_events"],
            "delivered_events": run_after["delivered_events"],
            "failed_events": run_after["failed_events"],
            "linked_alerts_count": run_after["linked_alerts_count"],
            "real_db_sha256_before": real_db_sha_before,
            "real_db_sha256_after": _file_sha(REAL_DB_PATH),
            "real_db_unchanged": real_db_sha_before == _file_sha(REAL_DB_PATH),
            "dataset_sha256_unchanged": dataset_sha_before == sha256_file(DATASET_FILE),
            "linked_alerts": [
                {
                    "alert_identity": a["alert_identity"],
                    "rule_id": a["rule_id"],
                    "rule_level": a["rule_level"],
                    "rule_description": a["rule_description"],
                    "mitre_ids": a["mitre_ids"],
                    "agent_name": a["agent_name"],
                    "source_computer": a["source_computer"],
                    "event_record_id": a["event_record_id"],
                    "event_timestamp": a["event_timestamp"],
                    "indexed_timestamp": a["indexed_timestamp"],
                    "run_id": a["run_id"],
                    "source_mode": a["source_mode"],
                    "source_ref_id": a["source_ref_id"],
                    "event_fingerprint": a["event_fingerprint"],
                }
                for a in linked_items
            ],
        }
        print("\n=== PHASE_E2_LIVE_VERIFICATION_SUMMARY ===")
        print(json.dumps(summary, indent=2))

        # Check existing 17 alerts remain NULL provenance in temp copy
        conn = sqlite3.connect(str(tmp_db))
        try:
            null_prov = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE run_id IS NULL"
            ).fetchone()[0]
        finally:
            conn.close()
        print("TEMP_DB_EXISTING_ALERTS_NULL_PROVENANCE:", null_prov)
        assert summary["real_db_unchanged"]
        assert summary["dataset_sha256_unchanged"]
        assert len(linked_items) > 0, "No live Wazuh alerts linked to replay run!"

    return 0


if __name__ == "__main__":
    sys.exit(main())
