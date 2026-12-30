"""Comprehensive automated tests for Phase 4D Response Orchestration (SIMULATED ONLY).

All tests run against isolated temporary copies of `data/soar.db`.
Verifies all 30 requirements from the Phase 4D specification, including:
- Static catalog & parameter safety validation (no forbidden/override fields).
- Incident/alert targeting & DB CHECK constraint.
- Explicit state machine, separation of duties, approval/rejection/cancellation.
- Idempotent & genuinely concurrent execution (independent SQLite connections).
- Zero subprocess/shell calls.
- Complete history, approvals, append-only triggers, rollback, and timeline integration.
"""

from __future__ import annotations

import hashlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.api.app import create_app
from wazuh_soar.api.config import APIConfig
from wazuh_soar.api.database import get_schema_version
from wazuh_soar.api.response_engine import execute_simulation
from wazuh_soar.api.response_repository import InvalidTransitionError, ResponseRepository

REAL_DB_PATH = PROJECT_ROOT / "data" / "soar.db"
TEST_API_KEY = "test-secret-api-key-phase4d"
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


class TestPhase4DResponseOrchestration(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.db_path = self.tmp_path / "soar_4d_test.db"
        if not REAL_DB_PATH.exists():
            self.skipTest("data/soar.db not present for Phase 4D fixture copy")
        shutil.copy2(REAL_DB_PATH, self.db_path)
        self.initial_raw_digest = _alerts_raw_digest(self.db_path)

        self.cfg = APIConfig(
            host="127.0.0.1",
            port=8000,
            db_path=self.db_path,
            api_key=TEST_API_KEY,
            cors_origins=["http://localhost:5173"],
            env_path=self.tmp_path / "nonexistent.env",
        )
        self.app = create_app(self.cfg)
        self.client = TestClient(self.app)

        alerts = self.client.get("/api/v1/alerts?limit=100", headers=AUTH_HEADERS).json()["items"]
        self.by_rid = {a["event_record_id"]: a["alert_identity"] for a in alerts}
        self.assertEqual(len(alerts), 17)

    def tearDown(self) -> None:
        # Guarantee raw Wazuh alert JSON never changed during any test.
        self.assertEqual(_alerts_raw_digest(self.db_path), self.initial_raw_digest)
        self._tmp.cleanup()

    def _create_incident(self) -> str:
        resp = self.client.post(
            "/api/v1/incidents",
            headers=AUTH_HEADERS,
            json={
                "title": "LSASS Dump Containment Test",
                "severity": "critical",
                "priority": "p1",
                "created_by": "analyst1",
                "alert_ids": [self.by_rid["205113"], self.by_rid["205112"]],
                "association_reason": "Shared TaskMgr process GUID",
            },
        )
        self.assertEqual(resp.status_code, 201)
        return resp.json()["incident_id"]

    def _create_isolate_request(
        self,
        *,
        incident_id: str | None = None,
        alert_identity: str | None = None,
        requested_by: str = "analyst1",
    ) -> dict:
        body = {
            "action_id": "isolate_host",
            "parameters": {"hostname": "win-dc-262.attackrange.local"},
            "requested_by": requested_by,
            "reason": "Contain suspected LSASS dumping host (simulation).",
        }
        if incident_id is not None:
            body["incident_id"] = incident_id
        if alert_identity is not None:
            body["alert_identity"] = alert_identity
        resp = self.client.post("/api/v1/response/requests", headers=AUTH_HEADERS, json=body)
        self.assertEqual(resp.status_code, 201, resp.text)
        return resp.json()

    # --- Catalog & Validation (1-3) ---

    def test_catalog_predefined_only_and_client_overrides_rejected(self) -> None:
        res = self.client.get("/api/v1/response/actions", headers=AUTH_HEADERS)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertTrue(data["simulation_only"])
        ids = {item["action_id"] for item in data["items"]}
        self.assertEqual(
            ids,
            {
                "isolate_host",
                "disable_user",
                "terminate_process",
                "quarantine_file",
                "block_ip",
                "collect_forensics",
            },
        )
        self.assertTrue(all(item["requires_approval"] for item in data["items"]))

        inc_id = self._create_incident()
        # Unknown action ID rejected
        self.assertEqual(
            self.client.post(
                "/api/v1/response/requests",
                headers=AUTH_HEADERS,
                json={
                    "action_id": "run_powershell",
                    "incident_id": inc_id,
                    "parameters": {"command": "whoami"},
                    "requested_by": "analyst1",
                    "reason": "Should fail",
                },
            ).status_code,
            422,
        )
        # Client cannot override risk_level, status, approved_by, or requires_approval
        for forbidden_field, val in (
            ("risk_level", "low"),
            ("requires_approval", False),
            ("status", "approved"),
            ("approved_by", "lead1"),
            ("simulation_result_json", "{}"),
        ):
            r = self.client.post(
                "/api/v1/response/requests",
                headers=AUTH_HEADERS,
                json={
                    "action_id": "isolate_host",
                    "incident_id": inc_id,
                    "parameters": {"hostname": "win-dc-262"},
                    "requested_by": "analyst1",
                    "reason": "Override attempt",
                    forbidden_field: val,
                },
            )
            self.assertEqual(r.status_code, 422, f"{forbidden_field} must be rejected")

        # Forbidden parameter key rejected
        self.assertEqual(
            self.client.post(
                "/api/v1/response/requests",
                headers=AUTH_HEADERS,
                json={
                    "action_id": "isolate_host",
                    "incident_id": inc_id,
                    "parameters": {"hostname": "win-dc-262", "script": "rm -rf /"},
                    "requested_by": "analyst1",
                    "reason": "Forbidden param",
                },
            ).status_code,
            422,
        )
        # Invalid IP rejected for block_ip
        self.assertEqual(
            self.client.post(
                "/api/v1/response/requests",
                headers=AUTH_HEADERS,
                json={
                    "action_id": "block_ip",
                    "incident_id": inc_id,
                    "parameters": {"ip_address": "not-an-ip"},
                    "requested_by": "analyst1",
                    "reason": "Bad IP",
                },
            ).status_code,
            422,
        )

    # --- Request Creation & Targeting (4-7) ---

    def test_request_targeting_incident_alert_and_db_check(self) -> None:
        inc_id = self._create_incident()
        alert_id = self.by_rid["205113"]

        r_inc = self._create_incident_req = self._create_isolate_request(incident_id=inc_id)
        self.assertEqual(r_inc["incident_id"], inc_id)
        self.assertEqual(r_inc["status"], "pending_approval")
        self.assertEqual(r_inc["risk_level"], "high")
        self.assertEqual(r_inc["requested_auth_principal"], "api_key_client")

        r_alert = self._create_isolate_request(alert_identity=alert_id)
        self.assertEqual(r_alert["alert_identity"], alert_id)
        self.assertIsNone(r_alert["incident_id"])
        # Alert-only request preserves its own response history
        self.assertEqual(len(r_alert["history"]), 1)
        self.assertEqual(r_alert["history"][0]["new_status"], "pending_approval")

        # Invalid incident or alert rejected with 404
        self.assertEqual(
            self.client.post(
                "/api/v1/response/requests",
                headers=AUTH_HEADERS,
                json={
                    "action_id": "isolate_host",
                    "incident_id": "INC-MISSING",
                    "parameters": {"hostname": "win-dc-262"},
                    "requested_by": "analyst1",
                    "reason": "Missing inc",
                },
            ).status_code,
            404,
        )
        self.assertEqual(
            self.client.post(
                "/api/v1/response/requests",
                headers=AUTH_HEADERS,
                json={
                    "action_id": "isolate_host",
                    "alert_identity": "wazuh::MISSING",
                    "parameters": {"hostname": "win-dc-262"},
                    "requested_by": "analyst1",
                    "reason": "Missing alert",
                },
            ).status_code,
            404,
        )

        # Request with neither incident nor alert rejected with 422
        self.assertEqual(
            self.client.post(
                "/api/v1/response/requests",
                headers=AUTH_HEADERS,
                json={
                    "action_id": "isolate_host",
                    "parameters": {"hostname": "win-dc-262"},
                    "requested_by": "analyst1",
                    "reason": "No target",
                },
            ).status_code,
            422,
        )

        # DB CHECK constraint enforces target requirement even bypassing API
        conn = sqlite3.connect(str(self.db_path))
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    """
                    INSERT INTO response_actions (
                        response_id, incident_id, alert_identity, action_id, action_name,
                        risk_level, parameters_json, status, requested_by,
                        requested_auth_principal, requested_at, request_reason,
                        created_at, updated_at
                    ) VALUES ('RESP-BAD', NULL, NULL, 'isolate_host', 'Isolate Host',
                              'high', '{}', 'pending_approval', 'a', 'api_key_client',
                              '2026-01-01T00:00:00Z', 'r', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')
                    """
                )
        finally:
            conn.close()

    # --- Approval, Rejection, Cancellation & Transitions (8-13) ---

    def test_approval_sod_rejection_cancellation_and_invalid_transitions(self) -> None:
        inc_id = self._create_incident()
        req = self._create_isolate_request(incident_id=inc_id, requested_by="Alice")
        rid = req["response_id"]

        # Pending action cannot execute
        self.assertEqual(
            self.client.post(
                f"/api/v1/response/requests/{rid}/execute", headers=AUTH_HEADERS, json={}
            ).status_code,
            409,
        )

        # Requester cannot approve own request (case-insensitive)
        self.assertEqual(
            self.client.post(
                f"/api/v1/response/requests/{rid}/approve",
                headers=AUTH_HEADERS,
                json={"approver": "alice", "reason": "Self-approve attempt"},
            ).status_code,
            409,
        )

        # Empty reason rejected
        self.assertEqual(
            self.client.post(
                f"/api/v1/response/requests/{rid}/approve",
                headers=AUTH_HEADERS,
                json={"approver": "Bob", "reason": "   "},
            ).status_code,
            422,
        )

        # Valid approval succeeds
        approved = self.client.post(
            f"/api/v1/response/requests/{rid}/approve",
            headers=AUTH_HEADERS,
            json={"approver": "Bob", "reason": "Verified TaskMgr LSASS dump evidence."},
        )
        self.assertEqual(approved.status_code, 200)
        a_body = approved.json()
        self.assertEqual(a_body["status"], "approved")
        self.assertEqual(a_body["approved_by"], "Bob")
        self.assertEqual(a_body["approved_auth_principal"], "api_key_client")
        self.assertEqual(len(a_body["approvals"]), 1)
        self.assertEqual(a_body["approvals"][0]["decision"], "approved")

        # Duplicate approval rejected
        self.assertEqual(
            self.client.post(
                f"/api/v1/response/requests/{rid}/approve",
                headers=AUTH_HEADERS,
                json={"approver": "Carol", "reason": "Second approval"},
            ).status_code,
            409,
        )

        # Cancellation before execution works; cannot execute afterwards
        cancelled = self.client.post(
            f"/api/v1/response/requests/{rid}/cancel",
            headers=AUTH_HEADERS,
            json={"cancelled_by": "Bob", "reason": "Host already powered off in lab."},
        )
        self.assertEqual(cancelled.status_code, 200)
        self.assertEqual(cancelled.json()["status"], "cancelled")
        self.assertEqual(
            self.client.post(
                f"/api/v1/response/requests/{rid}/execute", headers=AUTH_HEADERS, json={}
            ).status_code,
            409,
        )

        # Rejection flow
        req2 = self._create_isolate_request(incident_id=inc_id, requested_by="Alice")
        rid2 = req2["response_id"]
        self.assertEqual(
            self.client.post(
                f"/api/v1/response/requests/{rid2}/reject",
                headers=AUTH_HEADERS,
                json={"approver": "Bob", "reason": "  "},
            ).status_code,
            422,
        )
        rejected = self.client.post(
            f"/api/v1/response/requests/{rid2}/reject",
            headers=AUTH_HEADERS,
            json={"approver": "Bob", "reason": "Benign scheduled maintenance."},
        )
        self.assertEqual(rejected.status_code, 200)
        self.assertEqual(rejected.json()["status"], "rejected")
        self.assertEqual(rejected.json()["approvals"][0]["decision"], "rejected")
        # Rejected action cannot execute or be approved later
        self.assertEqual(
            self.client.post(
                f"/api/v1/response/requests/{rid2}/execute", headers=AUTH_HEADERS, json={}
            ).status_code,
            409,
        )
        self.assertEqual(
            self.client.post(
                f"/api/v1/response/requests/{rid2}/approve",
                headers=AUTH_HEADERS,
                json={"approver": "Carol", "reason": "Late approve"},
            ).status_code,
            409,
        )

    # --- Execution, Safety, Failure Handling, Timeline & Audit (14-25) ---

    def test_simulated_execution_all_actions_no_subprocess_and_timeline_audit(self) -> None:
        inc_id = self._create_incident()
        with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("NO subprocess!")), \
             mock.patch.object(subprocess, "run", side_effect=AssertionError("NO subprocess!")):
            # Test full lifecycle on isolate_host through the API
            req = self._create_isolate_request(incident_id=inc_id, requested_by="Alice")
            rid = req["response_id"]
            self.client.post(
                f"/api/v1/response/requests/{rid}/approve",
                headers=AUTH_HEADERS,
                json={"approver": "Bob", "reason": "Approved for simulation."},
            )
            exec_res = self.client.post(
                f"/api/v1/response/requests/{rid}/execute",
                headers=AUTH_HEADERS,
                json={"executed_by": "soar-sim"},
            )
            self.assertEqual(exec_res.status_code, 200)
            body = exec_res.json()
            self.assertEqual(body["status"], "completed")
            self.assertTrue(body["simulation_result"]["simulation"])
            self.assertFalse(body["simulation_result"]["real_endpoint_modified"])
            self.assertEqual(body["simulation_result"]["action"], "isolate_host")

            # Idempotent guard: second execute returns 409 without re-executing
            exec_again = self.client.post(
                f"/api/v1/response/requests/{rid}/execute",
                headers=AUTH_HEADERS,
                json={"executed_by": "soar-sim"},
            )
            self.assertEqual(exec_again.status_code, 409)
            # Cannot cancel or reject after completion
            self.assertEqual(
                self.client.post(
                    f"/api/v1/response/requests/{rid}/cancel",
                    headers=AUTH_HEADERS,
                    json={"cancelled_by": "Bob", "reason": "Too late"},
                ).status_code,
                409,
            )
            self.assertEqual(
                self.client.post(
                    f"/api/v1/response/requests/{rid}/reject",
                    headers=AUTH_HEADERS,
                    json={"approver": "Bob", "reason": "Too late"},
                ).status_code,
                409,
            )

            # Smoke-test every remaining simulation handler directly
            samples = {
                "disable_user": {"username": "alice", "domain": "ATTACKRANGE"},
                "terminate_process": {
                    "hostname": "win-dc-262",
                    "process_image": r"C:\Windows\System32\Taskmgr.exe",
                    "process_id": 4242,
                },
                "quarantine_file": {
                    "hostname": "win-dc-262",
                    "file_path": r"C:\Users\Administrator\AppData\Local\Temp\lsass.DMP",
                },
                "block_ip": {"ip_address": "198.51.100.10", "duration_minutes": 60},
                "collect_forensics": {"hostname": "win-dc-262", "artifacts": ["memory_meta"]},
            }
            for act_id, params in samples.items():
                out = execute_simulation(act_id, params)
                self.assertTrue(out["simulation"])
                self.assertFalse(out["real_endpoint_modified"])
                self.assertEqual(out["action"], act_id)

        # Verify response history completeness
        detail = self.client.get(
            f"/api/v1/response/requests/{rid}", headers=AUTH_HEADERS
        ).json()
        self.assertEqual(
            [h["new_status"] for h in detail["history"]],
            ["pending_approval", "approved", "executing", "completed"],
        )

        # Verify incident audit log contains all 4 response actions
        audit = self.client.get(
            f"/api/v1/incidents/{inc_id}/audit", headers=AUTH_HEADERS
        ).json()["items"]
        audit_actions = [a["action"] for a in audit]
        for expected in (
            "response_requested",
            "response_approved",
            "response_execution_started",
            "response_execution_completed",
        ):
            self.assertIn(expected, audit_actions)

        # Verify incident timeline exposes them under source_category='response_action'
        tl = self.client.get(
            f"/api/v1/incidents/{inc_id}/timeline", headers=AUTH_HEADERS
        ).json()["items"]
        resp_events = [e for e in tl if e["source_category"] == "response_action"]
        self.assertEqual(
            [e["event_type"] for e in resp_events],
            [
                "response_requested",
                "response_approved",
                "response_execution_started",
                "response_execution_completed",
            ],
        )

    def test_concurrent_execution_runs_simulation_exactly_once(self) -> None:
        inc_id = self._create_incident()
        req = self._create_isolate_request(incident_id=inc_id, requested_by="Alice")
        rid = req["response_id"]
        self.client.post(
            f"/api/v1/response/requests/{rid}/approve",
            headers=AUTH_HEADERS,
            json={"approver": "Bob", "reason": "Approved for concurrency check."},
        )

        call_count = 0
        count_lock = threading.Lock()

        def slow_sim(action_id: str, params: dict) -> dict:
            nonlocal call_count
            with count_lock:
                call_count += 1
            time.sleep(0.05)
            return execute_simulation(action_id, params)

        # Two independent ResponseRepository instances -> independent SQLite connections
        repo1 = ResponseRepository(self.db_path, simulation_runner=slow_sim)
        repo2 = ResponseRepository(self.db_path, simulation_runner=slow_sim)
        barrier = threading.Barrier(2)
        outcomes: list[str] = []
        outcomes_lock = threading.Lock()

        def worker(repo: ResponseRepository, name: str) -> None:
            barrier.wait()
            try:
                res = repo.execute_request(rid, executed_by=name, auth_principal="api_key_client")
                with outcomes_lock:
                    outcomes.append(res["status"])
            except InvalidTransitionError:
                with outcomes_lock:
                    outcomes.append("conflict")

        t1 = threading.Thread(target=worker, args=(repo1, "worker-1"))
        t2 = threading.Thread(target=worker, args=(repo2, "worker-2"))
        t1.start()
        t2.start()
        t1.join(timeout=5)
        t2.join(timeout=5)

        self.assertEqual(call_count, 1, "Simulation handler MUST execute exactly once!")
        self.assertEqual(sorted(outcomes), ["completed", "conflict"])

    def test_simulation_failure_records_failed_state_without_traceback(self) -> None:
        inc_id = self._create_incident()
        req = self._create_isolate_request(incident_id=inc_id, requested_by="Alice")
        rid = req["response_id"]
        self.client.post(
            f"/api/v1/response/requests/{rid}/approve",
            headers=AUTH_HEADERS,
            json={"approver": "Bob", "reason": "Approved for failure test."},
        )

        def boom(_action_id: str, _params: dict) -> dict:
            raise RuntimeError("secret-internal-token-do-not-leak")

        failing_repo = ResponseRepository(self.db_path, simulation_runner=boom)
        result = failing_repo.execute_request(
            rid, executed_by="soar-sim", auth_principal="api_key_client"
        )
        self.assertEqual(result["status"], "failed")
        self.assertIsNone(result["simulation_result"])
        self.assertEqual(result["error_message"], "Simulation handler failed unexpectedly.")
        self.assertNotIn("secret-internal-token", result["error_message"])
        self.assertEqual(
            [h["new_status"] for h in result["history"]],
            ["pending_approval", "approved", "executing", "failed"],
        )

        audit = self.client.get(
            f"/api/v1/incidents/{inc_id}/audit?action=response_execution_failed",
            headers=AUTH_HEADERS,
        ).json()
        self.assertEqual(audit["total"], 1)

    # --- Reliability, Auth, Rollback & Triggers (26-28) ---

    def test_auth_required_rollback_and_append_only_triggers(self) -> None:
        self.assertEqual(self.client.get("/api/v1/response/actions").status_code, 401)
        self.assertEqual(self.client.get("/api/v1/response/requests").status_code, 401)
        self.assertEqual(
            self.client.post("/api/v1/response/requests", json={}).status_code, 401
        )
        self.assertEqual(
            self.client.get("/api/v1/response/requests/RESP-1").status_code, 401
        )
        for suffix in ("approve", "reject", "cancel", "execute"):
            self.assertEqual(
                self.client.post(f"/api/v1/response/requests/RESP-1/{suffix}", json={}).status_code,
                401,
            )

        inc_id = self._create_incident()
        with mock.patch(
            "wazuh_soar.api.response_repository.append_audit_event",
            side_effect=RuntimeError("simulated audit failure"),
        ):
            with self.assertRaises(RuntimeError):
                self.client.post(
                    "/api/v1/response/requests",
                    headers=AUTH_HEADERS,
                    json={
                        "action_id": "isolate_host",
                        "incident_id": inc_id,
                        "parameters": {"hostname": "win-dc-262"},
                        "requested_by": "Alice",
                        "reason": "Must roll back",
                    },
                )
        self.assertEqual(
            self.client.get("/api/v1/response/requests", headers=AUTH_HEADERS).json()["total"],
            0,
        )

        req = self._create_isolate_request(incident_id=inc_id, requested_by="Alice")
        rid = req["response_id"]
        self.client.post(
            f"/api/v1/response/requests/{rid}/approve",
            headers=AUTH_HEADERS,
            json={"approver": "Bob", "reason": "Trigger check"},
        )

        self.assertGreaterEqual(get_schema_version(self.db_path), 4)
        conn = sqlite3.connect(str(self.db_path))
        try:
            for tbl in ("incident_audit_log", "response_action_history", "response_approvals"):
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute(f"DELETE FROM {tbl}")
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE response_action_history SET actor = 'tamper'")
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE response_approvals SET approver = 'tamper'")
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
