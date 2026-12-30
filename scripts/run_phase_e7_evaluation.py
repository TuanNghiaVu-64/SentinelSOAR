"""Phase E7 — End-to-End Closed-Loop Validation & Full 7,960-Event Evaluation.

Executes against the REAL Wazuh 4.14.9 pipeline (`ingest/sysmon_replay.jsonl`
-> Windows Agent `GooningMachine` -> Manager rules `100100-100142` -> Indexer
-> strict-TLS AlertPoller) while using an isolated temporary SQLite copy so
`data/soar.db` remains uncorrupted and unmodified.

Produces `docs/phase_e7_evaluation_summary.json` with empirical measurements.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import shutil
import sqlite3
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.api.app import create_app
from wazuh_soar.api.config import APIConfig
from wazuh_soar.integration import (
    AlertPoller,
    AlertQueryFilter,
    AlertStore,
    WazuhIndexerClient,
    load_config,
)
from wazuh_soar.replay import sha256_file
from wazuh_soar.telemetry.datasets import DEFAULT_T1003_DIR

REAL_DB_PATH = PROJECT_ROOT / "data" / "soar.db"
INGEST_PATH = PROJECT_ROOT / "ingest" / "sysmon_replay.jsonl"
DATASET_PATH = DEFAULT_T1003_DIR / "windows-sysmon.log"
SUMMARY_OUT = PROJECT_ROOT / "docs" / "phase_e7_evaluation_summary.json"


def _file_sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def _poll_until_stable(
    indexer_client: WazuhIndexerClient,
    db_path: Path,
    checkpoint_name: str,
    run_id: str,
    api_client: TestClient,
    headers: dict,
    *,
    min_expected: int = 1,
    stable_polls: int = 2,
    interval_s: float = 6.0,
    max_wait_s: float = 120.0,
) -> tuple[int, float]:
    t0 = time.monotonic()
    last_count = -1
    unchanged_streak = 0
    while time.monotonic() - t0 < max_wait_s:
        time.sleep(interval_s)
        with AlertStore(db_path) as store:
            poller = AlertPoller(
                indexer_client,
                store,
                checkpoint_name=checkpoint_name,
                page_size=500,
                overlap_seconds=300,
                base_filter=AlertQueryFilter(rule_groups=["sysmon_replay"]),
            )
            poll_res = poller.poll_once()
        cnt = api_client.get(
            f"/api/v1/lab/runs/{run_id}/alerts?limit=1", headers=headers
        ).json()["total"]
        print(
            f"  [{checkpoint_name}] t={time.monotonic()-t0:5.1f}s "
            f"fetched={poll_res.fetched_count} inserted={poll_res.inserted_count} "
            f"linked_to_run={cnt}"
        )
        if cnt >= min_expected and cnt == last_count:
            unchanged_streak += 1
            if unchanged_streak >= stable_polls:
                break
        else:
            unchanged_streak = 0
        last_count = cnt
    return max(last_count, 0), round(time.monotonic() - t0, 2)


def main() -> int:
    real_db_sha_before = _file_sha(REAL_DB_PATH)
    dataset_sha_before = sha256_file(DATASET_PATH)
    idx_cfg = load_config()
    indexer_client = WazuhIndexerClient(idx_cfg)
    api_key = secrets.token_urlsafe(24)
    headers = {"X-API-Key": api_key}

    with tempfile.TemporaryDirectory() as tmp:
        tmp_db = Path(tmp) / "soar_e7_eval.db"
        shutil.copy2(REAL_DB_PATH, tmp_db)

        cfg = APIConfig(
            host="127.0.0.1",
            port=8000,
            db_path=tmp_db,
            api_key=api_key,
            cors_origins=["http://localhost:5173"],
            ingest_jsonl_path=INGEST_PATH,
            default_sync_rule_groups=["sysmon_replay"],
            env_path=Path(tmp) / "nonexistent.env",
        )
        app = create_app(cfg)
        client = TestClient(app)

        # ---- PART 1: Closed-Loop Synthetic Workflow ----
        print("\n=== E7 PART 1: CLOSED-LOOP SYNTHETIC WORKFLOW (syn_taskmgr_lsass_dump) ===")
        sim_res = client.post(
            "/api/v1/lab/simulations",
            json={"scenario_id": "syn_taskmgr_lsass_dump", "created_by": "e7-evaluator"},
            headers=headers,
        )
        assert sim_res.status_code == 202, sim_res.text
        syn_run_id = sim_res.json()["run_id"]
        syn_fin = app.state.simulation_service.wait_for_run(syn_run_id, timeout=15.0)
        assert syn_fin is not None and syn_fin["status"] == "completed"

        syn_alerts_cnt, syn_ingest_s = _poll_until_stable(
            indexer_client,
            tmp_db,
            "e7_syn_poller",
            syn_run_id,
            client,
            headers,
            min_expected=2,
            stable_polls=1,
            interval_s=5.0,
            max_wait_s=45.0,
        )
        syn_alerts = client.get(
            f"/api/v1/lab/runs/{syn_run_id}/alerts?limit=20", headers=headers
        ).json()["items"]
        syn_alert_ids = [a["alert_identity"] for a in syn_alerts]

        # Correlate -> Create Incident -> Note + Finding -> Response (SoD) -> Asset Mutated
        corr = client.post(
            "/api/v1/incidents/correlations/suggest",
            json={
                "time_window_seconds": 300,
                "min_score": 4,
                "include_low_severity": False,
                "alert_ids": syn_alert_ids,
            },
            headers=headers,
        ).json()
        inc = client.post(
            "/api/v1/incidents",
            json={
                "title": "E7 Closed-Loop TaskMgr LSASS Dump",
                "severity": "critical",
                "priority": "p1",
                "created_by": "Alice",
                "alert_ids": syn_alert_ids,
                "association_reason": "Promoted from E7 closed-loop correlation verification",
            },
            headers=headers,
        ).json()
        inc_id = inc["incident_id"]

        client.post(
            f"/api/v1/incidents/{inc_id}/notes",
            json={"author": "Alice", "content": "Verified TaskMgr dbgcore/dbghelp trace and lsass.DMP creation."},
            headers=headers,
        )
        client.post(
            f"/api/v1/incidents/{inc_id}/findings",
            json={
                "analyst": "Alice",
                "finding_type": "confirmed_evidence",
                "title": "Simulated LSASS memory dump verified",
                "description": "Both Wazuh rules 100117 and 100142 correlated on simulated host.",
                "confidence": "high",
            },
            headers=headers,
        )

        syn_assets = client.get(f"/api/v1/assets?run_id={syn_run_id}", headers=headers).json()["items"]
        host_asset = next(a for a in syn_assets if a["asset_type"] == "host")
        resp_req = client.post(
            "/api/v1/response/requests",
            json={
                "action_id": "isolate_host",
                "incident_id": inc_id,
                "target_asset_id": host_asset["asset_id"],
                "parameters": {"hostname": host_asset["display_name"]},
                "requested_by": "Alice",
                "reason": "Contain simulated host after TaskMgr dump detection",
            },
            headers=headers,
        ).json()
        resp_id = resp_req["response_id"]
        self_appr_status = client.post(
            f"/api/v1/response/requests/{resp_id}/approve",
            json={"approver": "Alice", "reason": "Self-approval must fail"},
            headers=headers,
        ).status_code
        assert self_appr_status == 409

        client.post(
            f"/api/v1/response/requests/{resp_id}/approve",
            json={"approver": "Bob", "reason": "Confirmed correlation and evidence"},
            headers=headers,
        )
        resp_done = client.post(
            f"/api/v1/response/requests/{resp_id}/execute",
            json={"executed_by": "soar-simulator"},
            headers=headers,
        ).json()
        host_after = client.get(f"/api/v1/assets/{host_asset['asset_id']}", headers=headers).json()
        timeline = client.get(f"/api/v1/incidents/{inc_id}/timeline?limit=50", headers=headers).json()
        timeline_cats = Counter(e["source_category"] for e in timeline["items"])

        closed_loop_summary = {
            "run_id": syn_run_id,
            "simulated_host": syn_fin["simulated_host"],
            "delivered_events": syn_fin["delivered_events"],
            "indexed_alerts_count": syn_alerts_cnt,
            "ingest_wait_seconds": syn_ingest_s,
            "alert_rules": sorted(f"{a['rule_id']}:L{a['rule_level']}" for a in syn_alerts),
            "correlation_suggestions_count": corr["suggestions_count"],
            "incident_id": inc_id,
            "self_approval_http_status": self_appr_status,
            "response_id": resp_id,
            "response_status": resp_done["status"],
            "real_endpoint_modified": resp_done["simulation_result"]["real_endpoint_modified"],
            "host_asset_status_before": "active",
            "host_asset_status_after": host_after["status"],
            "host_asset_events_count": len(host_after["events"]),
            "timeline_categories": dict(timeline_cats),
        }
        print("CLOSED_LOOP_PASS:", json.dumps(closed_loop_summary, indent=2))
        assert closed_loop_summary["host_asset_status_after"] == "isolated"

        # ---- PART 2: Full 7,960-Event Historical T1003.001 Replay & Evaluation ----
        print("\n=== E7 PART 2: FULL 7,960-EVENT HISTORICAL T1003.001 EVALUATION ===")
        t_start = time.monotonic()
        rep_res = client.post(
            "/api/v1/lab/replays",
            json={
                "dataset_id": "t1003_001_windows_sysmon",
                "created_by": "e7-evaluator",
                "limit": 8000,
                "offset": 0,
                "speed": 0.0,
                "sort_chronological": True,
                "skip_duplicates": True,
            },
            headers=headers,
        )
        assert rep_res.status_code == 202, rep_res.text
        full_run_id = rep_res.json()["run_id"]
        full_fin = app.state.replay_service.wait_for_run(full_run_id, timeout=180.0)
        delivery_elapsed_s = round(time.monotonic() - t_start, 2)
        assert full_fin is not None
        print(
            f"Full replay finished: status={full_fin['status']} "
            f"planned={full_fin['planned_events']} delivered={full_fin['delivered_events']} "
            f"skipped_dup={full_fin['skipped_duplicates']} failed={full_fin['failed_events']} "
            f"elapsed={delivery_elapsed_s}s"
        )

        # Wait for Wazuh Agent -> Manager -> Indexer to stabilize
        linked_total, indexer_wait_s = _poll_until_stable(
            indexer_client,
            tmp_db,
            "e7_full_poller",
            full_run_id,
            client,
            headers,
            min_expected=1,
            stable_polls=3,
            interval_s=8.0,
            max_wait_s=150.0,
        )

        # Aggregate rule ID, severity level, and Event ID stats from SQLite
        conn = sqlite3.connect(str(tmp_db))
        conn.row_factory = sqlite3.Row
        try:
            rule_dist = {
                f"{r['rule_id']} (L{r['rule_level']})": int(r["cnt"])
                for r in conn.execute(
                    """
                    SELECT rule_id, rule_level, COUNT(*) AS cnt
                    FROM alerts WHERE run_id = ?
                    GROUP BY rule_id, rule_level
                    ORDER BY rule_level DESC, cnt DESC
                    """,
                    (full_run_id,),
                ).fetchall()
            }
            eid_dist = {
                str(r["event_id"]): int(r["cnt"])
                for r in conn.execute(
                    "SELECT event_id, COUNT(*) AS cnt FROM alerts WHERE run_id = ? GROUP BY event_id ORDER BY cnt DESC",
                    (full_run_id,),
                ).fetchall()
            }
            total_alerts_in_temp = int(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])
            null_prov_remaining = int(conn.execute("SELECT COUNT(*) FROM alerts WHERE run_id IS NULL").fetchone()[0])
        finally:
            conn.close()

        # SQLite query performance benchmarks
        t_q1 = time.perf_counter()
        client.get("/api/v1/alerts?limit=50&offset=0", headers=headers)
        list_ms = round((time.perf_counter() - t_q1) * 1000, 2)

        t_q2 = time.perf_counter()
        client.get(f"/api/v1/alerts?run_id={full_run_id}&min_level=7&limit=50", headers=headers)
        filter_ms = round((time.perf_counter() - t_q2) * 1000, 2)

        t_q3 = time.perf_counter()
        full_corr = client.post(
            "/api/v1/incidents/correlations/suggest",
            json={"time_window_seconds": 60, "min_score": 4, "include_low_severity": False},
            headers=headers,
        ).json()
        corr_ms = round((time.perf_counter() - t_q3) * 1000, 2)

        real_db_sha_after = _file_sha(REAL_DB_PATH)
        dataset_sha_after = sha256_file(DATASET_PATH)

        summary = {
            "closed_loop_synthetic": closed_loop_summary,
            "full_historical_evaluation": {
                "run_id": full_run_id,
                "dataset_id": "t1003_001_windows_sysmon",
                "run_status": full_fin["status"],
                "planned_events": full_fin["planned_events"],
                "generated_events": full_fin["generated_events"],
                "delivered_events": full_fin["delivered_events"],
                "skipped_duplicates": full_fin["skipped_duplicates"],
                "failed_events": full_fin["failed_events"],
                "delivery_elapsed_seconds": delivery_elapsed_s,
                "delivery_rate_events_per_sec": round(
                    full_fin["delivered_events"] / max(delivery_elapsed_s, 0.01), 1
                ),
                "indexer_stabilization_seconds": indexer_wait_s,
                "linked_wazuh_alerts": linked_total,
                "total_alerts_in_temp_db": total_alerts_in_temp,
                "existing_null_provenance_alerts": null_prov_remaining,
                "rule_level_distribution": rule_dist,
                "event_id_distribution_of_alerts": eid_dist,
                "query_timings_ms": {
                    "list_alerts_50": list_ms,
                    "filter_run_and_min_level_7": filter_ms,
                    "correlation_engine_high_sev": corr_ms,
                },
                "correlation_suggestions_high_sev": full_corr["suggestions_count"],
                "correlation_alerts_evaluated": full_corr["alerts_evaluated"],
            },
            "integrity": {
                "real_db_unchanged": real_db_sha_before == real_db_sha_after,
                "real_db_sha256": real_db_sha_after,
                "dataset_unchanged": dataset_sha_before == dataset_sha_after,
                "dataset_sha256": dataset_sha_after,
            },
        }
        SUMMARY_OUT.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print("\n=== PHASE_E7_SUMMARY_WRITTEN ===")
        print(json.dumps(summary, indent=2))
        assert summary["integrity"]["real_db_unchanged"]
        assert summary["integrity"]["dataset_unchanged"]

    return 0


if __name__ == "__main__":
    sys.exit(main())
