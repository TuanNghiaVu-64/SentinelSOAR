"""Automated tests for Phase E3 — Synthetic Attack Simulation Engine & API.

Strictly isolated against temporary SQLite DB copies and temporary JSONL files.
Never executes real OS commands, subprocesses, or endpoint remediation.
Live `data/soar.db` and `ingest/sysmon_replay.jsonl` are never written.
"""

from __future__ import annotations

import ast
import json
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.api.app import create_app
from wazuh_soar.api.config import APIConfig
from wazuh_soar.api.simulation_service import SimulationService
from wazuh_soar.integration.normalizer import normalize_indexer_hit
from wazuh_soar.integration.storage import AlertStore
from wazuh_soar.simulation import (
    SimulationParameters,
    generate_scenario_events,
    get_scenario,
    list_scenarios,
)
from wazuh_soar.telemetry import TelemetryDeliveryService

REAL_DB_PATH = PROJECT_ROOT / "data" / "soar.db"
TEST_API_KEY = "test-secret-api-key-phase-e3"
AUTH_HEADERS = {"X-API-Key": TEST_API_KEY}


class TestPhaseE3SyntheticSimulation(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.db_path = self.tmp_path / "soar_e3_test.db"
        self.ingest_path = self.tmp_path / "sysmon_replay.jsonl"

        if not REAL_DB_PATH.exists():
            self.skipTest("data/soar.db not present for Phase E3 fixture copy")
        shutil.copy2(REAL_DB_PATH, self.db_path)

        self.cfg = APIConfig(
            host="127.0.0.1",
            port=8000,
            db_path=self.db_path,
            api_key=TEST_API_KEY,
            cors_origins=["http://localhost:5173"],
            ingest_jsonl_path=self.ingest_path,
            env_path=self.tmp_path / "nonexistent.env",
        )
        self.app = create_app(self.cfg)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_simulation_module_never_imports_subprocess_or_os_exec(self) -> None:
        sim_dir = SRC_DIR / "wazuh_soar" / "simulation"
        forbidden = {"subprocess", "pty", "popen"}
        for py_file in sim_dir.glob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], forbidden, f"{py_file} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], forbidden, f"{py_file} imports from {node.module}")
                elif isinstance(node, ast.Attribute) and node.attr in {"system", "popen", "execv", "spawnl"}:
                    self.fail(f"{py_file} references forbidden OS execution attr {node.attr}")

    def test_auth_required_on_all_e3_endpoints(self) -> None:
        endpoints = [
            ("GET", "/api/v1/lab/scenarios"),
            ("GET", "/api/v1/lab/scenarios/syn_lsass_procdump"),
            ("POST", "/api/v1/lab/simulations"),
        ]
        for method, path in endpoints:
            self.assertEqual(self.client.request(method, path).status_code, 401)
            self.assertEqual(
                self.client.request(method, path, headers={"X-API-Key": "bad"}).status_code,
                401,
            )

    def test_scenario_catalog_and_detail_endpoints(self) -> None:
        res = self.client.get("/api/v1/lab/scenarios", headers=AUTH_HEADERS)
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["total"], 4)
        ids = {s["scenario_id"] for s in body["items"]}
        self.assertEqual(
            ids,
            {
                "syn_lsass_procdump",
                "syn_taskmgr_lsass_dump",
                "syn_lsass_remote_thread",
                "syn_creddump_cmdline",
            },
        )
        for item in body["items"]:
            self.assertIn("No real OS commands", item["synthetic_only_notice"])

        det = self.client.get("/api/v1/lab/scenarios/syn_taskmgr_lsass_dump", headers=AUTH_HEADERS)
        self.assertEqual(det.status_code, 200)
        detail = det.json()
        self.assertEqual(detail["event_count"], 2)
        self.assertEqual([s["expected_rule_id"] for s in detail["event_sequence"]], ["100117", "100142"])

        missing = self.client.get("/api/v1/lab/scenarios/syn_unknown", headers=AUTH_HEADERS)
        self.assertEqual(missing.status_code, 404)

    def test_simulation_request_validation(self) -> None:
        # Unknown scenario -> 404
        r_unknown = self.client.post(
            "/api/v1/lab/simulations",
            json={"scenario_id": "does_not_exist", "created_by": "analyst"},
            headers=AUTH_HEADERS,
        )
        self.assertEqual(r_unknown.status_code, 404)

        bad_payloads = [
            {"scenario_id": "syn_lsass_procdump", "created_by": "  "},
            {"scenario_id": "syn_lsass_procdump", "created_by": "a", "simulated_host": "bad host; rm -rf"},
            {"scenario_id": "syn_lsass_procdump", "created_by": "a", "simulated_user": "user\nInjected"},
            {"scenario_id": "syn_lsass_procdump", "created_by": "a", "tool_image": 'C:\\a.exe" --evil'},
            {"scenario_id": "syn_lsass_procdump", "created_by": "a", "lsass_pid": 1},
            {"scenario_id": "syn_lsass_procdump", "created_by": "a", "step_delay_seconds": 99},
            {"scenario_id": "syn_lsass_procdump", "created_by": "a", "extra_cmd": "whoami"},
        ]
        for payload in bad_payloads:
            res = self.client.post("/api/v1/lab/simulations", json=payload, headers=AUTH_HEADERS)
            self.assertEqual(res.status_code, 422, f"Expected 422 for {payload}")

    def test_all_four_scenarios_generate_valid_synthetic_provenance_and_no_soar_replay(self) -> None:
        seen_hosts: set[str] = set()
        for scenario in list_scenarios():
            start = self.client.post(
                "/api/v1/lab/simulations",
                json={"scenario_id": scenario.scenario_id, "created_by": "alice"},
                headers=AUTH_HEADERS,
            )
            self.assertEqual(start.status_code, 202)
            run_id = start.json()["run_id"]
            fin = self.app.state.simulation_service.wait_for_run(run_id, timeout=10.0)
            assert fin is not None
            self.assertEqual(fin["status"], "completed")
            self.assertEqual(fin["run_type"], "synthetic_simulation")
            self.assertEqual(fin["planned_events"], len(scenario.event_sequence))
            self.assertEqual(fin["delivered_events"], len(scenario.event_sequence))
            self.assertEqual(fin["failed_events"], 0)
            host = fin["simulated_host"]
            self.assertTrue(host.startswith("sim-win-") and host.endswith(".lab.local"))
            self.assertNotIn(host, seen_hosts)
            seen_hosts.add(host)

            tel = self.client.get(f"/api/v1/lab/runs/{run_id}/telemetry", headers=AUTH_HEADERS).json()
            self.assertEqual(tel["total"], len(scenario.event_sequence))
            for idx, item in enumerate(tel["items"], start=1):
                payload = item["payload"]
                self.assertIn("win", payload)
                self.assertIn("soar_provenance", payload)
                self.assertNotIn("soar_replay", payload)
                prov = payload["soar_provenance"]
                self.assertEqual(prov["run_id"], run_id)
                self.assertEqual(prov["mode"], "synthetic_simulation")
                self.assertEqual(prov["synthetic"], "true")
                self.assertEqual(prov["source_ref_id"], scenario.scenario_id)
                self.assertEqual(prov["event_seq"], str(idx))
                self.assertEqual(prov["simulated_host"], host)
                self.assertTrue(all(isinstance(v, str) for v in prov.values()))
                self.assertEqual(payload["win"]["system"]["computer"], host)
                self.assertEqual(
                    payload["win"]["system"]["channel"],
                    "Microsoft-Windows-Sysmon/Operational",
                )
                self.assertEqual(
                    payload["win"]["system"]["providerName"],
                    "Microsoft-Windows-Sysmon",
                )

        # Total lines in temp JSONL match 3 + 2 + 2 + 3 = 10 intact JSON lines
        lines = self.ingest_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 10)
        for line in lines:
            parsed = json.loads(line)
            self.assertNotIn("soar_replay", parsed)

    def test_custom_params_alert_linkage_and_existing_alerts_preserved(self) -> None:
        start = self.client.post(
            "/api/v1/lab/simulations",
            json={
                "scenario_id": "syn_lsass_remote_thread",
                "created_by": "bob",
                "simulated_host": "custom-sim-01.lab.local",
                "simulated_user": r"LAB\custom-bob",
                "tool_image": r"C:\Temp\my_loader.exe",
                "lsass_pid": 912,
            },
            headers=AUTH_HEADERS,
        )
        self.assertEqual(start.status_code, 202)
        run_id = start.json()["run_id"]
        fin = self.app.state.simulation_service.wait_for_run(run_id, timeout=10.0)
        assert fin is not None
        self.assertEqual(fin["simulated_host"], "custom-sim-01.lab.local")

        tel = self.client.get(f"/api/v1/lab/runs/{run_id}/telemetry", headers=AUTH_HEADERS).json()["items"]
        self.assertEqual(tel[0]["payload"]["win"]["eventdata"]["sourceImage"], r"C:\Temp\my_loader.exe")
        self.assertEqual(tel[0]["payload"]["win"]["eventdata"]["targetProcessId"], "912")
        self.assertEqual(tel[1]["payload"]["win"]["eventdata"]["sourceUser"], r"LAB\custom-bob")

        # Simulate Wazuh indexing both alerts and verify run_id + source_mode linkage
        for i, item in enumerate(tel, start=1):
            hit = {
                "_index": "wazuh-alerts-4.x-2026.12.30",
                "_id": f"e3-syn-{i}",
                "_source": {
                    "@timestamp": "2026-12-30T05:00:00.000Z",
                    "agent": {"id": "001", "name": "GooningMachine", "ip": "127.0.0.1"},
                    "rule": {"id": "100115" if i == 1 else "100122", "level": 12, "groups": ["sysmon_replay"]},
                    "decoder": {"name": "json"},
                    "data": item["payload"],
                },
            }
            with AlertStore(self.db_path) as store:
                self.assertTrue(store.upsert_alert(normalize_indexer_hit(hit)))

        run_alerts = self.client.get(f"/api/v1/lab/runs/{run_id}/alerts", headers=AUTH_HEADERS).json()
        self.assertEqual(run_alerts["total"], 2)
        self.assertTrue(all(a["source_mode"] == "synthetic_simulation" for a in run_alerts["items"]))

        flt = self.client.get(
            f"/api/v1/alerts?run_id={run_id}&source_mode=synthetic_simulation",
            headers=AUTH_HEADERS,
        ).json()
        self.assertEqual(flt["total"], 2)

        # Existing 17 alerts remain completely untouched with NULL provenance
        conn = sqlite3.connect(str(self.db_path))
        try:
            null_cnt = conn.execute("SELECT COUNT(*) FROM alerts WHERE run_id IS NULL").fetchone()[0]
            self.assertEqual(null_cnt, 17)
        finally:
            conn.close()

        self.assertEqual(self.client.get("/api/v1/health").json()["version"], self.app.version)

    def test_stop_synthetic_simulation_mid_run_and_conflict(self) -> None:
        start = self.client.post(
            "/api/v1/lab/simulations",
            json={
                "scenario_id": "syn_lsass_procdump",
                "created_by": "carol",
                "step_delay_seconds": 1.5,
            },
            headers=AUTH_HEADERS,
        )
        self.assertEqual(start.status_code, 202)
        run_id = start.json()["run_id"]
        time.sleep(0.25)

        stop_res = self.client.post(f"/api/v1/lab/runs/{run_id}/stop", headers=AUTH_HEADERS)
        self.assertEqual(stop_res.status_code, 200)
        fin = self.app.state.simulation_service.wait_for_run(run_id, timeout=5.0)
        assert fin is not None
        self.assertEqual(fin["status"], "stopped")
        self.assertLess(fin["delivered_events"], 3)
        self.assertIsNotNone(fin["ended_at"])

        again = self.client.post(f"/api/v1/lab/runs/{run_id}/stop", headers=AUTH_HEADERS)
        self.assertEqual(again.status_code, 409)

    def test_delivery_failure_marks_partial_or_failed(self) -> None:
        calls = {"n": 0}

        def fail_second(handle, data: bytes) -> int:
            calls["n"] += 1
            if calls["n"] == 2:
                raise OSError("Simulated IO failure")
            return handle.write(data)

        svc = SimulationService(
            self.app.state.run_repository,
            ingest_jsonl_path=self.tmp_path / "fail_sim.jsonl",
            delivery_service=TelemetryDeliveryService(
                self.tmp_path / "fail_sim.jsonl",
                writer_hook=fail_second,
            ),
        )
        self.app.state.simulation_service = svc
        r = self.client.post(
            "/api/v1/lab/simulations",
            json={"scenario_id": "syn_taskmgr_lsass_dump", "created_by": "dave"},
            headers=AUTH_HEADERS,
        )
        self.assertEqual(r.status_code, 202)
        fin = svc.wait_for_run(r.json()["run_id"], timeout=10.0)
        assert fin is not None
        self.assertEqual(fin["status"], "partial_failure")
        self.assertEqual(fin["delivered_events"], 1)
        self.assertEqual(fin["failed_events"], 1)

    def test_generator_is_deterministic_for_same_inputs(self) -> None:
        from datetime import datetime, timezone

        sc = get_scenario("syn_creddump_cmdline")
        params = SimulationParameters(
            run_id="RUN-20261230-DEADBEEF",
            simulated_host="sim-win-deadbeef.lab.local",
            simulated_user=sc.default_user,
            base_time_utc=datetime(2026, 12, 30, 5, 0, 0, tzinfo=timezone.utc),
        )
        a = generate_scenario_events(sc, params)
        b = generate_scenario_events(sc, params)
        self.assertEqual([e.event_fingerprint for e in a], [e.event_fingerprint for e in b])


if __name__ == "__main__":
    unittest.main()
