"""Automated tests for Phase 4B incident management, many-to-many links, and correlation."""

from __future__ import annotations

import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.api.app import create_app
from wazuh_soar.api.config import APIConfig
from wazuh_soar.api.correlation import AlertFeatures, correlate_alerts, evaluate_pair
from wazuh_soar.api.database import get_schema_version

REAL_DB_PATH = PROJECT_ROOT / "data" / "soar.db"
TEST_API_KEY = "test-secret-api-key-phase4b"
AUTH_HEADERS = {"X-API-Key": TEST_API_KEY}


class TestPhase4BIncidentsAndCorrelation(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.db_path = self.tmp_path / "soar_4b_test.db"
        if not REAL_DB_PATH.exists():
            self.skipTest("data/soar.db not present for Phase 4B fixture copy")
        shutil.copy2(REAL_DB_PATH, self.db_path)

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

        # Look up real alert identities by EventRecordID for readable assertions.
        alerts = self.client.get("/api/v1/alerts?limit=100", headers=AUTH_HEADERS).json()["items"]
        self.by_rid = {a["event_record_id"]: a["alert_identity"] for a in alerts}
        self.assertEqual(len(alerts), 17)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_auth_required_on_all_incident_endpoints(self) -> None:
        self.assertEqual(self.client.get("/api/v1/incidents").status_code, 401)
        self.assertEqual(
            self.client.post("/api/v1/incidents", json={"title": "x"}).status_code, 401
        )
        self.assertEqual(
            self.client.post("/api/v1/incidents/correlations/suggest", json={}).status_code, 401
        )

    def test_existing_records_preserved_and_migration_version_2(self) -> None:
        self.assertGreaterEqual(get_schema_version(self.db_path), 2)
        conn = sqlite3.connect(str(self.db_path))
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 17)
            self.assertGreaterEqual(
                conn.execute("SELECT COUNT(*) FROM poll_checkpoints").fetchone()[0], 1
            )
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) FROM schema_migrations WHERE version IN (1, 2)"
                ).fetchone()[0],
                2,
            )
        finally:
            conn.close()

    def test_incident_crud_status_lifecycle_and_separate_severity_priority(self) -> None:
        create = self.client.post(
            "/api/v1/incidents",
            headers=AUTH_HEADERS,
            json={
                "title": "Task Manager LSASS Dump Investigation",
                "description": "Review TaskMgr dbgcore.DLL access and .dmp file creation.",
                "severity": "critical",
                "priority": "p2",
                "created_by": "analyst1",
                "alert_ids": [self.by_rid["205113"], self.by_rid["205112"]],
                "association_reason": "Shared process GUID on win-dc-262",
            },
        )
        self.assertEqual(create.status_code, 201)
        inc = create.json()
        inc_id = inc["incident_id"]
        self.assertTrue(inc_id.startswith("INC-"))
        self.assertEqual(inc["severity"], "critical")
        self.assertEqual(inc["priority"], "p2")
        self.assertEqual(inc["status"], "new")
        self.assertEqual(inc["classification"], "unclassified")
        self.assertIsNone(inc["resolved_at"])
        self.assertEqual(inc["alert_count"], 2)
        self.assertEqual(len(inc["alerts"]), 2)

        # Filtering & pagination
        listed = self.client.get(
            "/api/v1/incidents?severity=critical&priority=p2&limit=10&offset=0",
            headers=AUTH_HEADERS,
        ).json()
        self.assertEqual(listed["total"], 1)
        self.assertEqual(listed["items"][0]["incident_id"], inc_id)

        # Status progression -> resolved sets resolved_at; reopening clears it.
        for next_status in ("investigating", "contained"):
            r = self.client.patch(
                f"/api/v1/incidents/{inc_id}",
                headers=AUTH_HEADERS,
                json={"status": next_status, "assigned_to": "analyst2"},
            )
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.json()["status"], next_status)
            self.assertIsNone(r.json()["resolved_at"])

        resolved = self.client.patch(
            f"/api/v1/incidents/{inc_id}",
            headers=AUTH_HEADERS,
            json={"status": "resolved", "classification": "true_positive"},
        )
        self.assertEqual(resolved.status_code, 200)
        self.assertIsNotNone(resolved.json()["resolved_at"])
        self.assertEqual(resolved.json()["classification"], "true_positive")

        closed = self.client.patch(
            f"/api/v1/incidents/{inc_id}",
            headers=AUTH_HEADERS,
            json={"status": "closed"},
        )
        self.assertEqual(closed.status_code, 200)
        self.assertEqual(closed.json()["resolved_at"], resolved.json()["resolved_at"])

        reopened = self.client.patch(
            f"/api/v1/incidents/{inc_id}",
            headers=AUTH_HEADERS,
            json={"status": "investigating"},
        )
        self.assertEqual(reopened.status_code, 200)
        self.assertIsNone(reopened.json()["resolved_at"])

    def test_many_to_many_duplicate_prevention_and_unlink_preserves_alert(self) -> None:
        a_taskmgr = self.by_rid["205113"]
        a_dump = self.by_rid["205112"]
        a_ui = self.by_rid["204850"]

        inc1 = self.client.post(
            "/api/v1/incidents",
            headers=AUTH_HEADERS,
            json={"title": "Incident A", "alert_ids": [a_taskmgr]},
        ).json()
        inc2 = self.client.post(
            "/api/v1/incidents",
            headers=AUTH_HEADERS,
            json={"title": "Incident B", "alert_ids": [a_taskmgr]},
        ).json()
        # Same alert legitimately linked to two separate incidents!
        self.assertEqual(inc1["alert_count"], 1)
        self.assertEqual(inc2["alert_count"], 1)

        # Duplicate link prevention + adding new alerts
        link_res = self.client.post(
            f"/api/v1/incidents/{inc1['incident_id']}/alerts",
            headers=AUTH_HEADERS,
            json={
                "alert_ids": [a_taskmgr, a_dump, a_ui, a_dump],
                "added_by": "analyst1",
                "reason": "Correlation review",
                "correlation_rule": "CORR-TEST",
            },
        )
        self.assertEqual(link_res.status_code, 200)
        body = link_res.json()
        self.assertEqual(body["added_count"], 2)
        self.assertEqual(body["duplicate_count"], 1)
        self.assertEqual(body["incident"]["alert_count"], 3)

        # Unlink removes association ONLY — underlying alert still exists.
        unlink = self.client.delete(
            f"/api/v1/incidents/{inc1['incident_id']}/alerts/{a_dump}",
            headers=AUTH_HEADERS,
        )
        self.assertEqual(unlink.status_code, 200)
        self.assertTrue(unlink.json()["removed"])
        self.assertTrue(unlink.json()["alert_preserved"])

        self.assertEqual(
            self.client.get(f"/api/v1/alerts/{a_dump}", headers=AUTH_HEADERS).status_code,
            200,
        )
        inc1_after = self.client.get(
            f"/api/v1/incidents/{inc1['incident_id']}", headers=AUTH_HEADERS
        ).json()
        self.assertEqual(inc1_after["alert_count"], 2)

        # Deleting a non-linked pair returns 404.
        self.assertEqual(
            self.client.delete(
                f"/api/v1/incidents/{inc1['incident_id']}/alerts/{a_dump}",
                headers=AUTH_HEADERS,
            ).status_code,
            404,
        )

    def test_transaction_rollback_and_invalid_ids(self) -> None:
        # 1 valid alert + 1 missing alert -> MUST roll back (0 incidents created!)
        bad = self.client.post(
            "/api/v1/incidents",
            headers=AUTH_HEADERS,
            json={
                "title": "Should Roll Back",
                "alert_ids": [self.by_rid["205113"], "wazuh-alerts-4.x-2026.12.29::DOES_NOT_EXIST"],
            },
        )
        self.assertEqual(bad.status_code, 404)
        self.assertEqual(
            self.client.get("/api/v1/incidents", headers=AUTH_HEADERS).json()["total"], 0
        )

        # Invalid incident ID & validation errors
        self.assertEqual(
            self.client.get("/api/v1/incidents/INC-MISSING", headers=AUTH_HEADERS).status_code,
            404,
        )
        self.assertEqual(
            self.client.patch(
                "/api/v1/incidents/INC-MISSING",
                headers=AUTH_HEADERS,
                json={"status": "closed"},
            ).status_code,
            404,
        )
        self.assertEqual(
            self.client.post(
                "/api/v1/incidents",
                headers=AUTH_HEADERS,
                json={"title": "Bad", "priority": "p9"},
            ).status_code,
            422,
        )

    def test_explainable_correlation_groups_related_and_separates_unrelated(self) -> None:
        resp = self.client.post(
            "/api/v1/incidents/correlations/suggest",
            headers=AUTH_HEADERS,
            json={"time_window_seconds": 60, "min_score": 4, "include_low_severity": False},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["suggestions_count"], 2)

        # Suggestions MUST NOT auto-create incidents!
        self.assertEqual(
            self.client.get("/api/v1/incidents", headers=AUTH_HEADERS).json()["total"], 0
        )

        by_host = {s["source_computer"]: s for s in data["suggestions"]}
        self.assertIn("win-dc-262.attackrange.local", by_host)
        self.assertIn("win-dc-807.attackrange.local", by_host)

        # win-dc-262: TaskMgr cluster (204850, 205112, 205113); NOT notprocdump64 (180245, ~4h43m earlier)!
        s_262 = by_host["win-dc-262.attackrange.local"]
        self.assertFalse(s_262["auto_created_incident"])
        self.assertTrue(s_262["analyst_review_required"])
        self.assertEqual(
            set(s_262["alert_ids"]),
            {self.by_rid["204850"], self.by_rid["205112"], self.by_rid["205113"]},
        )
        self.assertNotIn(self.by_rid["180245"], s_262["alert_ids"])
        self.assertIn("same_process_guid", s_262["matched_criteria"])
        self.assertIn("lsass_access_and_dump_file_chain", s_262["matched_criteria"])

        # win-dc-807: 15:52:58-15:53:03 burst (9 alerts); NOT powershell 1122 (102s earlier > 60s window)!
        s_807 = by_host["win-dc-807.attackrange.local"]
        self.assertNotIn(self.by_rid["1122"], s_807["alert_ids"])
        self.assertEqual(len(s_807["alert_ids"]), 9)
        self.assertIn("same_mitre_technique", s_807["matched_criteria"])
        self.assertIn("same_user_account", s_807["matched_criteria"])
        self.assertIn("same_process_guid", s_807["matched_criteria"])

    def test_never_correlates_on_severity_alone(self) -> None:
        f1 = AlertFeatures(
            alert_identity="idx::a",
            rule_id="100115",
            rule_level=12,
            source_computer="host-1",
            event_id="10",
            event_record_id="1",
            event_timestamp="2026-01-01T00:00:00Z",
            event_ts_epoch=1767225600.0,
            user_account=None,
            source_image=r"C:\toolA.exe",
            target_image=r"C:\Windows\system32\lsass.exe",
            source_process_guid="{AAA}",
            target_process_guid="{TGT1}",
            mitre_ids=set(),
            is_lsass_target=True,
            is_dump_file=False,
        )
        f2 = AlertFeatures(
            alert_identity="idx::b",
            rule_id="100115",
            rule_level=12,
            source_computer="host-1",
            event_id="10",
            event_record_id="2",
            event_timestamp="2026-01-01T00:00:10Z",
            event_ts_epoch=1767225610.0,
            user_account=None,
            source_image=r"C:\toolB.exe",
            target_image=r"C:\Windows\system32\lsass.exe",
            source_process_guid="{BBB}",
            target_process_guid="{TGT2}",
            mitre_ids=set(),
            is_lsass_target=True,
            is_dump_file=False,
        )
        self.assertIsNone(evaluate_pair(f1, f2, time_window_seconds=300))
        self.assertEqual(correlate_alerts([f1, f2], time_window_seconds=300, min_score=1), [])


if __name__ == "__main__":
    unittest.main()
