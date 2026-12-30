"""Automated tests for Phase E4 — Simulated Asset Inventory & Response Redesign.

Tests run strictly against isolated temporary SQLite database copies and
temporary JSONL ingestion targets. Zero real endpoints, accounts, processes,
files, or firewalls are modified. Live `data/soar.db` is untouched.
"""

from __future__ import annotations

import hashlib
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.api.app import create_app
from wazuh_soar.api.config import APIConfig
from wazuh_soar.api.database import get_schema_version
from wazuh_soar.api.response_repository import InvalidTransitionError, ResponseRepository

REAL_DB_PATH = PROJECT_ROOT / "data" / "soar.db"
TEST_API_KEY = "test-secret-api-key-phase-e4"
AUTH_HEADERS = {"X-API-Key": TEST_API_KEY}


def _alerts_raw_digest(db_path: Path) -> str:
    conn = sqlite3.connect(str(db_path))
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


class TestPhaseE4SimulatedAssetsAndResponses(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.db_path = self.tmp_path / "soar_e4_test.db"
        self.ingest_path = self.tmp_path / "sysmon_replay.jsonl"

        if not REAL_DB_PATH.exists():
            self.skipTest("data/soar.db not present for Phase E4 fixture copy")
        shutil.copy2(REAL_DB_PATH, self.db_path)
        self.raw_digest_before = _alerts_raw_digest(self.db_path)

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
        # Confirm idempotent re-run of Migration 6
        create_app(self.cfg)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _create_incident(self) -> str:
        res = self.client.post(
            "/api/v1/incidents",
            json={
                "title": "E4 Simulated Response Test Incident",
                "severity": "high",
                "priority": "p2",
                "created_by": "alice",
            },
            headers=AUTH_HEADERS,
        )
        self.assertEqual(res.status_code, 201)
        return res.json()["incident_id"]

    def _approve_and_execute(self, response_id: str, approver: str = "bob") -> dict:
        appr = self.client.post(
            f"/api/v1/response/requests/{response_id}/approve",
            json={"approver": approver, "reason": "Verified evidence"},
            headers=AUTH_HEADERS,
        )
        self.assertEqual(appr.status_code, 200, appr.text)
        exe = self.client.post(
            f"/api/v1/response/requests/{response_id}/execute",
            json={"executed_by": "soar-sim"},
            headers=AUTH_HEADERS,
        )
        self.assertEqual(exe.status_code, 200, exe.text)
        return exe.json()

    def test_migration6_preserves_alerts_and_enforces_constraints_and_triggers(self) -> None:
        self.assertGreaterEqual(get_schema_version(self.db_path), 6)
        self.assertEqual(_alerts_raw_digest(self.db_path), self.raw_digest_before)

        # Create manual fixture asset
        a = self.client.post(
            "/api/v1/assets",
            json={
                "asset_type": "host",
                "asset_key": "fixture-win-01.lab.local",
                "display_name": "fixture-win-01.lab.local",
            },
            headers=AUTH_HEADERS,
        )
        self.assertEqual(a.status_code, 201)
        aid = a.json()["asset_id"]

        # DB CHECK forbids is_simulated != 1
        conn = sqlite3.connect(str(self.db_path))
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE simulated_assets SET is_simulated = 0 WHERE asset_id = ?", (aid,))
            # Append-only triggers block UPDATE & DELETE on simulated_asset_events
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE simulated_asset_events SET new_status = 'hacked' WHERE asset_id = ?", (aid,))
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM simulated_asset_events WHERE asset_id = ?", (aid,))
        finally:
            conn.close()

    def test_auth_required_on_all_asset_endpoints(self) -> None:
        for method, path in [
            ("GET", "/api/v1/assets"),
            ("POST", "/api/v1/assets"),
            ("GET", "/api/v1/assets/ASSET-MISSING"),
        ]:
            self.assertEqual(self.client.request(method, path).status_code, 401)
            self.assertEqual(
                self.client.request(method, path, headers={"X-API-Key": "wrong"}).status_code,
                401,
            )

    def test_manual_fixture_crud_duplicate_and_filters(self) -> None:
        r1 = self.client.post(
            "/api/v1/assets",
            json={
                "asset_type": "host",
                "asset_key": "Manual-Host.Lab.Local",
                "display_name": "Manual-Host.Lab.Local",
                "attributes": {"os": "Windows 11 Lab"},
            },
            headers=AUTH_HEADERS,
        )
        self.assertEqual(r1.status_code, 201)
        host_id = r1.json()["asset_id"]
        self.assertEqual(r1.json()["asset_key"], "manual-host.lab.local")
        self.assertEqual(r1.json()["scope_key"], "manual")
        self.assertTrue(r1.json()["is_simulated"])

        # Duplicate in same manual scope -> 409
        dup = self.client.post(
            "/api/v1/assets",
            json={
                "asset_type": "host",
                "asset_key": "manual-host.lab.local",
                "display_name": "Dup Host",
            },
            headers=AUTH_HEADERS,
        )
        self.assertEqual(dup.status_code, 409)

        # Missing parent host / run -> 404
        self.assertEqual(
            self.client.post(
                "/api/v1/assets",
                json={
                    "asset_type": "file",
                    "asset_key": "x:c:\\a.dmp",
                    "display_name": "a.dmp",
                    "host_asset_id": "ASSET-NOPE",
                },
                headers=AUTH_HEADERS,
            ).status_code,
            404,
        )

        # Filter & search
        lst = self.client.get(
            "/api/v1/assets?asset_type=host&status=active&search=manual-host",
            headers=AUTH_HEADERS,
        ).json()
        self.assertEqual(lst["total"], 1)
        self.assertEqual(lst["items"][0]["asset_id"], host_id)
        self.assertEqual(self.client.get("/api/v1/assets/ASSET-NOPE", headers=AUTH_HEADERS).status_code, 404)

    def test_synthetic_run_auto_registers_assets_and_all_six_actions_mutate_safely(self) -> None:
        # 1. Start synthetic run -> auto-registers host, user, process, file
        sim = self.client.post(
            "/api/v1/lab/simulations",
            json={"scenario_id": "syn_lsass_procdump", "created_by": "alice"},
            headers=AUTH_HEADERS,
        )
        self.assertEqual(sim.status_code, 202)
        run_id = sim.json()["run_id"]
        fin = self.app.state.simulation_service.wait_for_run(run_id, timeout=10.0)
        assert fin is not None and fin["status"] == "completed"

        assets = self.client.get(f"/api/v1/assets?run_id={run_id}", headers=AUTH_HEADERS).json()["items"]
        by_type = {a["asset_type"]: a for a in assets}
        self.assertTrue({"host", "user", "process", "file"}.issubset(by_type.keys()))

        # Add manual IP fixture + extra active host fixture for forensics test
        ip_asset = self.client.post(
            "/api/v1/assets",
            json={"asset_type": "ip", "asset_key": "198.51.100.77", "display_name": "198.51.100.77"},
            headers=AUTH_HEADERS,
        ).json()
        active_host_2 = self.client.post(
            "/api/v1/assets",
            json={"asset_type": "host", "asset_key": "forensics-host.lab.local", "display_name": "forensics-host.lab.local"},
            headers=AUTH_HEADERS,
        ).json()

        inc_id = self._create_incident()
        host_asset = by_type["host"]
        cases = [
            ("isolate_host", host_asset["asset_id"], {"hostname": host_asset["display_name"]}, "isolated"),
            ("collect_forensics", host_asset["asset_id"], {"hostname": host_asset["display_name"]}, "isolated"),  # preserves isolated!
            ("collect_forensics", active_host_2["asset_id"], {"hostname": active_host_2["display_name"]}, "forensics_collected"),
            ("disable_user", by_type["user"]["asset_id"], {"username": by_type["user"]["display_name"]}, "disabled"),
            ("terminate_process", by_type["process"]["asset_id"], {"hostname": host_asset["display_name"], "process_image": r"C:\Tools\procdump64.exe"}, "terminated"),
            ("quarantine_file", by_type["file"]["asset_id"], {"hostname": host_asset["display_name"], "file_path": r"C:\Temp\lsass.dmp"}, "quarantined"),
            ("block_ip", ip_asset["asset_id"], {"ip_address": "198.51.100.77"}, "blocked"),
        ]

        for action_id, target_asset_id, params, expected_status in cases:
            req = self.client.post(
                "/api/v1/response/requests",
                json={
                    "action_id": action_id,
                    "incident_id": inc_id,
                    "target_asset_id": target_asset_id,
                    "parameters": params,
                    "requested_by": "alice",
                    "reason": f"Test {action_id}",
                },
                headers=AUTH_HEADERS,
            )
            self.assertEqual(req.status_code, 201, req.text)
            rid = req.json()["response_id"]

            # Self-approval STILL blocked!
            self_appr = self.client.post(
                f"/api/v1/response/requests/{rid}/approve",
                json={"approver": "Alice", "reason": "self"},
                headers=AUTH_HEADERS,
            )
            self.assertEqual(self_appr.status_code, 409)

            done = self._approve_and_execute(rid, approver="bob")
            self.assertEqual(done["status"], "completed")
            self.assertTrue(done["simulation_result"]["simulation"])
            self.assertFalse(done["simulation_result"]["real_endpoint_modified"])
            self.assertEqual(done["simulation_result"]["asset_effect"]["new_status"], expected_status)

            asset_after = self.client.get(f"/api/v1/assets/{target_asset_id}", headers=AUTH_HEADERS).json()
            self.assertEqual(asset_after["status"], expected_status)
            self.assertTrue(any(ev["response_id"] == rid for ev in asset_after["events"]))

        # Verify run_id inherited on host response request & filterable
        host_resps = self.client.get(
            f"/api/v1/response/requests?run_id={run_id}&target_asset_id={host_asset['asset_id']}",
            headers=AUTH_HEADERS,
        ).json()
        self.assertEqual(host_resps["total"], 2)

        # Verify incident audit log records all completions
        audit = self.client.get(f"/api/v1/incidents/{inc_id}/audit?limit=100", headers=AUTH_HEADERS).json()["items"]
        self.assertEqual(sum(1 for e in audit if e["action"] == "response_execution_completed"), len(cases))

        # Verify health version updated
        self.assertEqual(self.client.get("/api/v1/health").json()["version"], self.app.version)

    def test_type_mismatch_missing_asset_and_phase4d_backward_compat(self) -> None:
        inc_id = self._create_incident()
        user_asset = self.client.post(
            "/api/v1/assets",
            json={"asset_type": "user", "asset_key": r"lab\alice", "display_name": r"LAB\alice"},
            headers=AUTH_HEADERS,
        ).json()

        # Wrong asset type for isolate_host -> 422
        mismatch = self.client.post(
            "/api/v1/response/requests",
            json={
                "action_id": "isolate_host",
                "incident_id": inc_id,
                "target_asset_id": user_asset["asset_id"],
                "parameters": {"hostname": "x.lab.local"},
                "requested_by": "alice",
                "reason": "wrong type",
            },
            headers=AUTH_HEADERS,
        )
        self.assertEqual(mismatch.status_code, 422)

        # Missing target_asset_id -> 404
        missing = self.client.post(
            "/api/v1/response/requests",
            json={
                "action_id": "isolate_host",
                "incident_id": inc_id,
                "target_asset_id": "ASSET-DOES-NOT-EXIST",
                "parameters": {"hostname": "x.lab.local"},
                "requested_by": "alice",
                "reason": "missing",
            },
            headers=AUTH_HEADERS,
        )
        self.assertEqual(missing.status_code, 404)

        # Backward compatibility: no target_asset_id works like Phase 4D
        legacy = self.client.post(
            "/api/v1/response/requests",
            json={
                "action_id": "isolate_host",
                "incident_id": inc_id,
                "parameters": {"hostname": "legacy-host.lab.local"},
                "requested_by": "alice",
                "reason": "legacy compat",
            },
            headers=AUTH_HEADERS,
        )
        self.assertEqual(legacy.status_code, 201)
        done = self._approve_and_execute(legacy.json()["response_id"])
        self.assertEqual(done["status"], "completed")
        self.assertIsNone(done["target_asset_id"])
        self.assertNotIn("asset_effect", done["simulation_result"])

    def test_concurrent_execution_updates_asset_exactly_once(self) -> None:
        inc_id = self._create_incident()
        host = self.client.post(
            "/api/v1/assets",
            json={"asset_type": "host", "asset_key": "race.lab.local", "display_name": "race.lab.local"},
            headers=AUTH_HEADERS,
        ).json()
        req = self.client.post(
            "/api/v1/response/requests",
            json={
                "action_id": "isolate_host",
                "incident_id": inc_id,
                "target_asset_id": host["asset_id"],
                "parameters": {"hostname": "race.lab.local"},
                "requested_by": "alice",
                "reason": "concurrency test",
            },
            headers=AUTH_HEADERS,
        ).json()
        self.client.post(
            f"/api/v1/response/requests/{req['response_id']}/approve",
            json={"approver": "bob", "reason": "ok"},
            headers=AUTH_HEADERS,
        )

        barrier = threading.Barrier(2)
        outcomes: list[str] = []
        lock = threading.Lock()

        def worker() -> None:
            repo = ResponseRepository(self.db_path)
            barrier.wait()
            try:
                repo.execute_request(
                    req["response_id"], executed_by="sim-w", auth_principal="api_key_client"
                )
                with lock:
                    outcomes.append("ok")
            except InvalidTransitionError:
                with lock:
                    outcomes.append("conflict")

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)

        self.assertEqual(sorted(outcomes), ["conflict", "ok"])
        asset_after = self.client.get(f"/api/v1/assets/{host['asset_id']}", headers=AUTH_HEADERS).json()
        self.assertEqual(asset_after["status"], "isolated")
        iso_events = [e for e in asset_after["events"] if e["action_type"] == "isolate_host"]
        self.assertEqual(len(iso_events), 1)

    def test_rollback_when_asset_mutation_fails(self) -> None:
        inc_id = self._create_incident()
        host = self.client.post(
            "/api/v1/assets",
            json={"asset_type": "host", "asset_key": "rb.lab.local", "display_name": "rb.lab.local"},
            headers=AUTH_HEADERS,
        ).json()
        req = self.client.post(
            "/api/v1/response/requests",
            json={
                "action_id": "isolate_host",
                "incident_id": inc_id,
                "target_asset_id": host["asset_id"],
                "parameters": {"hostname": "rb.lab.local"},
                "requested_by": "alice",
                "reason": "rollback test",
            },
            headers=AUTH_HEADERS,
        ).json()
        self.client.post(
            f"/api/v1/response/requests/{req['response_id']}/approve",
            json={"approver": "bob", "reason": "ok"},
            headers=AUTH_HEADERS,
        )

        def boom(*_args, **_kwargs):
            raise RuntimeError("Simulated asset write failure")

        failing_repo = ResponseRepository(self.db_path, asset_effect_applier=boom)
        with self.assertRaises(RuntimeError):
            failing_repo.execute_request(
                req["response_id"], executed_by="sim", auth_principal="api_key_client"
            )

        asset_after = self.client.get(f"/api/v1/assets/{host['asset_id']}", headers=AUTH_HEADERS).json()
        self.assertEqual(asset_after["status"], "active")
        self.assertEqual(len(asset_after["events"]), 1)  # only initial 'registered'
        resp_after = self.client.get(f"/api/v1/response/requests/{req['response_id']}", headers=AUTH_HEADERS).json()
        self.assertNotEqual(resp_after["status"], "completed")
        self.assertFalse(any(h["new_status"] == "completed" for h in resp_after["history"]))


if __name__ == "__main__":
    unittest.main()
