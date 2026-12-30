"""Phase E3 live Wazuh verification script.

Modes:
  --logtest  Generates all 10 events across all 4 synthetic scenarios and runs
             each through `wazuh-logtest` inside `single-node-wazuh.manager-1`
             (non-destructive; writes NOTHING to ingest JSONL or data/soar.db).
  --live     Starts 1 complete synthetic scenario (`syn_lsass_procdump`, 3 events)
             via `POST /api/v1/lab/simulations` using an isolated temp copy of
             `data/soar.db` and the real locked Option A `ingest/sysmon_replay.jsonl`,
             polls Wazuh Indexer strictly over TLS, and verifies all 3 real Wazuh
             alerts link back to `run_id` with `source_mode="synthetic_simulation"`.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import shutil
import sqlite3
import subprocess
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
    AlertPoller,
    AlertQueryFilter,
    AlertStore,
    WazuhIndexerClient,
    load_config,
)
from wazuh_soar.simulation import (
    SimulationParameters,
    generate_scenario_events,
    list_scenarios,
)
from wazuh_soar.telemetry import generate_run_hostname, generate_run_id

REAL_DB_PATH = PROJECT_ROOT / "data" / "soar.db"
INGEST_PATH = PROJECT_ROOT / "ingest" / "sysmon_replay.jsonl"


def _file_sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def _parse_logtest_output(raw: str) -> dict:
    phase3 = raw.split("**Phase 3:", 1)[1] if "**Phase 3:" in raw else raw
    m_id = re.search(r"id:\s*'(\d+)'", phase3)
    m_lvl = re.search(r"level:\s*'(\d+)'", phase3)
    m_mitre_block = re.search(r"mitre\.id:\s*'\[([^\]]*)\]'", phase3)
    mitre_ids = re.findall(r'"([^"]+)"', m_mitre_block.group(1)) if m_mitre_block else []
    m_mode = re.search(r"soar_provenance\.mode:\s*'([^']+)'", raw)
    m_synth = re.search(r"soar_provenance\.synthetic:\s*'([^']+)'", raw)
    m_run = re.search(r"soar_provenance\.run_id:\s*'([^']+)'", raw)
    m_host = re.search(r"win\.system\.computer:\s*'([^']+)'", raw)
    return {
        "rule_id": m_id.group(1) if m_id else None,
        "level": int(m_lvl.group(1)) if m_lvl else None,
        "mitre_ids": mitre_ids,
        "prov_mode": m_mode.group(1) if m_mode else None,
        "prov_synthetic": m_synth.group(1) if m_synth else None,
        "prov_run_id": m_run.group(1) if m_run else None,
        "win_computer": m_host.group(1) if m_host else None,
    }


def run_logtest_all_scenarios() -> int:
    all_ok = True
    results = []
    for scenario in list_scenarios():
        rid = generate_run_id()
        host = generate_run_hostname(rid)
        params = SimulationParameters(
            run_id=rid,
            simulated_host=host,
            simulated_user=scenario.default_user,
        )
        events = generate_scenario_events(scenario, params)
        for step, ev in zip(scenario.event_sequence, events):
            line = json.dumps(ev.payload, ensure_ascii=False, separators=(",", ":")) + "\n"
            proc = subprocess.run(
                ["docker", "exec", "-i", "single-node-wazuh.manager-1", "/var/ossec/bin/wazuh-logtest"],
                input=line,
                text=True,
                capture_output=True,
                timeout=20,
            )
            combined = proc.stdout + "\n" + proc.stderr
            parsed = _parse_logtest_output(combined)
            ok = (
                parsed["rule_id"] == step.expected_rule_id
                and parsed["level"] == step.expected_rule_level
                and parsed["prov_mode"] == "synthetic_simulation"
                and parsed["prov_synthetic"] == "true"
                and parsed["prov_run_id"] == rid
                and parsed["win_computer"] == host
            )
            if not ok:
                all_ok = False
            results.append({
                "scenario_id": scenario.scenario_id,
                "step": step.step_seq,
                "event_id": step.event_id,
                "expected_rule": step.expected_rule_id,
                "actual_rule": parsed["rule_id"],
                "expected_level": step.expected_rule_level,
                "actual_level": parsed["level"],
                "expected_mitre": step.expected_mitre_ids,
                "actual_mitre": parsed["mitre_ids"],
                "prov_mode": parsed["prov_mode"],
                "prov_synthetic": parsed["prov_synthetic"],
                "win_computer": parsed["win_computer"],
                "pass": ok,
            })

    print(json.dumps({"all_passed": all_ok, "total_events": len(results), "results": results}, indent=2))
    return 0 if all_ok else 1


def run_live_end_to_end() -> int:
    real_db_sha_before = _file_sha(REAL_DB_PATH)
    idx_cfg = load_config()
    api_key = secrets.token_urlsafe(24)
    headers = {"X-API-Key": api_key}

    with tempfile.TemporaryDirectory() as tmp:
        tmp_db = Path(tmp) / "soar_e3_live_tmp.db"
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

        start_res = client.post(
            "/api/v1/lab/simulations",
            json={"scenario_id": "syn_lsass_procdump", "created_by": "e3-live-verifier"},
            headers=headers,
        )
        assert start_res.status_code == 202, start_res.text
        run_id = start_res.json()["run_id"]
        fin = app.state.simulation_service.wait_for_run(run_id, timeout=15.0)
        assert fin is not None
        assert fin["status"] == "completed"
        assert fin["delivered_events"] == 3
        print("SIMULATION_FINISHED:", json.dumps(fin, indent=2))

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
                    checkpoint_name="e3_live_verify_poller",
                    page_size=100,
                    overlap_seconds=300,
                    base_filter=AlertQueryFilter(rule_groups=["sysmon_replay"]),
                )
                poll_res = poller.poll_once()
            ra = client.get(f"/api/v1/lab/runs/{run_id}/alerts?limit=20", headers=headers).json()
            linked_items = ra["items"]
            print(
                f"Poll attempt {attempt}: fetched={poll_res.fetched_count} "
                f"inserted={poll_res.inserted_count} linked_to_run={ra['total']}"
            )
            if ra["total"] >= 3:
                break

        run_after = client.get(f"/api/v1/lab/runs/{run_id}", headers=headers).json()
        real_db_sha_after = _file_sha(REAL_DB_PATH)
        conn = sqlite3.connect(str(tmp_db))
        try:
            null_prov = conn.execute("SELECT COUNT(*) FROM alerts WHERE run_id IS NULL").fetchone()[0]
        finally:
            conn.close()

        summary = {
            "run_id": run_id,
            "scenario_id": "syn_lsass_procdump",
            "simulated_host": run_after["simulated_host"],
            "run_status": run_after["status"],
            "delivered_events": run_after["delivered_events"],
            "linked_alerts_count": run_after["linked_alerts_count"],
            "real_db_unchanged": real_db_sha_before == real_db_sha_after,
            "temp_db_existing_alerts_null_provenance": null_prov,
            "linked_alerts": [
                {
                    "alert_identity": a["alert_identity"],
                    "rule_id": a["rule_id"],
                    "rule_level": a["rule_level"],
                    "mitre_ids": a["mitre_ids"],
                    "event_id": a["event_id"],
                    "source_image": a["source_image"],
                    "target_image": a["target_image"],
                    "agent_name": a["agent_name"],
                    "source_computer": a["source_computer"],
                    "event_timestamp": a["event_timestamp"],
                    "indexed_timestamp": a["indexed_timestamp"],
                    "run_id": a["run_id"],
                    "source_mode": a["source_mode"],
                    "source_ref_id": a["source_ref_id"],
                }
                for a in linked_items
            ],
        }
        print("\n=== PHASE_E3_LIVE_VERIFICATION_SUMMARY ===")
        print(json.dumps(summary, indent=2))
        assert summary["real_db_unchanged"]
        assert len(linked_items) == 3, f"Expected 3 linked alerts, got {len(linked_items)}"
        return 0


def main() -> int:
    if "--logtest" in sys.argv:
        return run_logtest_all_scenarios()
    if "--live" in sys.argv:
        return run_live_end_to_end()
    print("Usage: python scripts/verify_phase_e3_live.py --logtest | --live")
    return 1


if __name__ == "__main__":
    sys.exit(main())
