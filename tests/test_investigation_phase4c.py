"""Automated tests for Phase 4C Investigation Workspace.

All tests run on isolated temporary copies of `data/soar.db` so live records
are never modified or polluted.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import sys
import tempfile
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

REAL_DB_PATH = PROJECT_ROOT / "data" / "soar.db"
TEST_API_KEY = "test-secret-api-key-phase4c"
AUTH_HEADERS = {"X-API-Key": TEST_API_KEY}


class TestPhase4CInvestigationWorkspace(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.db_path = self.tmp_path / "soar_4c_test.db"
        if not REAL_DB_PATH.exists():
            self.skipTest("data/soar.db not present for Phase 4C fixture copy")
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

        alerts = self.client.get("/api/v1/alerts?limit=100", headers=AUTH_HEADERS).json()["items"]
        self.by_rid = {a["event_record_id"]: a["alert_identity"] for a in alerts}
        self.assertEqual(len(alerts), 17)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _create_sample_incident(self) -> str:
        resp = self.client.post(
            "/api/v1/incidents",
            headers=AUTH_HEADERS,
            json={
                "title": "TaskMgr LSASS Dump Investigation",
                "description": "Investigating Task Manager access to lsass.exe and dump creation.",
                "severity": "critical",
                "priority": "p2",
                "created_by": "analyst1",
                "alert_ids": [self.by_rid["205113"], self.by_rid["205112"]],
                "association_reason": "Shared process GUID on win-dc-262",
            },
        )
        self.assertEqual(resp.status_code, 201)
        return resp.json()["incident_id"]

    def test_migration_version_3_preserves_existing_records(self) -> None:
        self.assertGreaterEqual(get_schema_version(self.db_path), 3)
        conn = sqlite3.connect(str(self.db_path))
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 17)
            self.assertGreaterEqual(
                conn.execute("SELECT COUNT(*) FROM poll_checkpoints").fetchone()[0], 1
            )
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) FROM schema_migrations WHERE version IN (1, 2, 3)"
                ).fetchone()[0],
                3,
            )
        finally:
            conn.close()

    def test_auth_required_on_all_phase4c_endpoints(self) -> None:
        inc_id = self._create_sample_incident()
        checks = [
            ("GET", f"/api/v1/incidents/{inc_id}/notes"),
            ("POST", f"/api/v1/incidents/{inc_id}/notes"),
            ("GET", f"/api/v1/incidents/{inc_id}/findings"),
            ("POST", f"/api/v1/incidents/{inc_id}/findings"),
            ("GET", f"/api/v1/incidents/{inc_id}/timeline"),
            ("GET", f"/api/v1/incidents/{inc_id}/evidence"),
            ("GET", f"/api/v1/incidents/{inc_id}/audit"),
        ]
        for method, path in checks:
            r = self.client.request(method, path, json={} if method == "POST" else None)
            self.assertEqual(r.status_code, 401, f"{method} {path} should require X-API-Key")

    def test_notes_crud_revision_history_and_soft_delete(self) -> None:
        inc_id = self._create_sample_incident()

        # Blank author/content rejected
        self.assertEqual(
            self.client.post(
                f"/api/v1/incidents/{inc_id}/notes",
                headers=AUTH_HEADERS,
                json={"author": "   ", "content": "ok"},
            ).status_code,
            422,
        )
        self.assertEqual(
            self.client.post(
                f"/api/v1/incidents/{inc_id}/notes",
                headers=AUTH_HEADERS,
                json={"author": "analyst1", "content": "  "},
            ).status_code,
            422,
        )

        created = self.client.post(
            f"/api/v1/incidents/{inc_id}/notes",
            headers=AUTH_HEADERS,
            json={"author": "analyst1", "content": "Initial note: checking dbgcore.DLL call trace."},
        )
        self.assertEqual(created.status_code, 201)
        note = created.json()
        note_id = note["note_id"]
        self.assertEqual(note["author"], "analyst1")
        self.assertEqual(note["revision_count"], 1)
        self.assertFalse(note["is_deleted"])
        self.assertEqual(note["history"][0]["change_type"], "created")

        # Cannot overwrite original author via PATCH (extra="forbid")
        self.assertEqual(
            self.client.patch(
                f"/api/v1/incidents/{inc_id}/notes/{note_id}",
                headers=AUTH_HEADERS,
                json={"editor": "analyst2", "author": "spoofed", "content": "hack"},
            ).status_code,
            422,
        )

        # Update note by analyst2 -> preserves original author and records revision v2
        updated = self.client.patch(
            f"/api/v1/incidents/{inc_id}/notes/{note_id}",
            headers=AUTH_HEADERS,
            json={"editor": "analyst2", "content": "Confirmed TaskMgr invoked dbgcore.DLL."},
        )
        self.assertEqual(updated.status_code, 200)
        u_body = updated.json()
        self.assertEqual(u_body["author"], "analyst1")
        self.assertEqual(u_body["revision_count"], 2)
        self.assertEqual(u_body["history"][1]["version"], 2)
        self.assertEqual(u_body["history"][1]["edited_by"], "analyst2")
        self.assertEqual(u_body["history"][1]["change_type"], "updated")
        self.assertEqual(
            u_body["history"][1]["previous_content"],
            "Initial note: checking dbgcore.DLL call trace.",
        )

        # Soft-delete preserves content & history
        deleted = self.client.delete(
            f"/api/v1/incidents/{inc_id}/notes/{note_id}?deleted_by=lead1",
            headers=AUTH_HEADERS,
        )
        self.assertEqual(deleted.status_code, 200)
        d_body = deleted.json()
        self.assertTrue(d_body["is_deleted"])
        self.assertEqual(d_body["deleted_by"], "lead1")
        self.assertEqual(d_body["revision_count"], 3)
        self.assertEqual(d_body["history"][2]["change_type"], "soft_deleted")

        # Default list hides soft-deleted; include_deleted=true shows it; GET still returns it
        self.assertEqual(
            self.client.get(f"/api/v1/incidents/{inc_id}/notes", headers=AUTH_HEADERS).json()["total"],
            0,
        )
        self.assertEqual(
            self.client.get(
                f"/api/v1/incidents/{inc_id}/notes?include_deleted=true", headers=AUTH_HEADERS
            ).json()["total"],
            1,
        )
        self.assertEqual(
            self.client.get(
                f"/api/v1/incidents/{inc_id}/notes/{note_id}", headers=AUTH_HEADERS
            ).status_code,
            200,
        )

        # Editing or re-deleting soft-deleted note returns 409 Conflict
        self.assertEqual(
            self.client.patch(
                f"/api/v1/incidents/{inc_id}/notes/{note_id}",
                headers=AUTH_HEADERS,
                json={"editor": "analyst2", "content": "nope"},
            ).status_code,
            409,
        )
        self.assertEqual(
            self.client.delete(
                f"/api/v1/incidents/{inc_id}/notes/{note_id}", headers=AUTH_HEADERS
            ).status_code,
            409,
        )

    def test_findings_validation_and_manual_confirmation(self) -> None:
        inc_id = self._create_sample_incident()

        # Invalid finding_type & confidence rejected
        self.assertEqual(
            self.client.post(
                f"/api/v1/incidents/{inc_id}/findings",
                headers=AUTH_HEADERS,
                json={
                    "analyst": "analyst1",
                    "finding_type": "auto_confirmed",
                    "title": "Bad type",
                    "description": "Invalid",
                    "confidence": "high",
                },
            ).status_code,
            422,
        )
        self.assertEqual(
            self.client.post(
                f"/api/v1/incidents/{inc_id}/findings",
                headers=AUTH_HEADERS,
                json={
                    "analyst": "analyst1",
                    "finding_type": "hypothesis",
                    "title": "Bad conf",
                    "description": "Invalid",
                    "confidence": "certain",
                },
            ).status_code,
            422,
        )

        # Hypothesis stays hypothesis (never auto-confirmed)
        f_resp = self.client.post(
            f"/api/v1/incidents/{inc_id}/findings",
            headers=AUTH_HEADERS,
            json={
                "analyst": "analyst1",
                "finding_type": "hypothesis",
                "title": "Interactive LSASS memory dump via TaskMgr",
                "description": "Process access followed by lsass.DMP creation suggests dumping.",
                "confidence": "medium",
            },
        )
        self.assertEqual(f_resp.status_code, 201)
        finding = f_resp.json()
        self.assertEqual(finding["finding_type"], "hypothesis")
        self.assertEqual(finding["confidence"], "medium")

        # Analyst explicitly updates hypothesis -> confirmed_evidence / high
        upd = self.client.patch(
            f"/api/v1/incidents/{inc_id}/findings/{finding['finding_id']}",
            headers=AUTH_HEADERS,
            json={
                "updated_by": "lead1",
                "finding_type": "confirmed_evidence",
                "confidence": "high",
            },
        )
        self.assertEqual(upd.status_code, 200)
        self.assertEqual(upd.json()["finding_type"], "confirmed_evidence")
        self.assertEqual(upd.json()["confidence"], "high")

        listed = self.client.get(
            f"/api/v1/incidents/{inc_id}/findings?finding_type=confirmed_evidence&confidence=high",
            headers=AUTH_HEADERS,
        ).json()
        self.assertEqual(listed["total"], 1)

    def test_timeline_chronological_ordering_and_timestamp_separation(self) -> None:
        inc_id = self._create_sample_incident()
        self.client.patch(
            f"/api/v1/incidents/{inc_id}",
            headers=AUTH_HEADERS,
            json={
                "updated_by": "analyst1",
                "status": "investigating",
                "severity": "high",
                "priority": "p1",
                "classification": "suspicious",
                "assigned_to": "analyst2",
            },
        )
        self.client.post(
            f"/api/v1/incidents/{inc_id}/notes",
            headers=AUTH_HEADERS,
            json={"author": "analyst2", "content": "Reviewing process call trace."},
        )
        self.client.post(
            f"/api/v1/incidents/{inc_id}/findings",
            headers=AUTH_HEADERS,
            json={
                "analyst": "analyst2",
                "finding_type": "observation",
                "title": "dbgcore.DLL observed",
                "description": "Call trace references dbgcore.DLL.",
                "confidence": "high",
            },
        )

        # Insert a simulated Phase 4D-style audit row directly to prove forward compatibility.
        conn = sqlite3.connect(str(self.db_path))
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO incident_audit_log (
                        incident_id, action, actor, entity_type, entity_id,
                        previous_value_json, new_value_json, description, occurred_at
                    ) VALUES (?, 'response_simulated', 'soar-sim', 'response', 'RESP-1',
                              NULL, '{}', 'Simulated future Phase 4D entry.', '2026-12-31T00:00:00+00:00')
                    """,
                    (inc_id,),
                )
        finally:
            conn.close()

        tl = self.client.get(f"/api/v1/incidents/{inc_id}/timeline", headers=AUTH_HEADERS).json()
        items = tl["items"]
        self.assertGreaterEqual(len(items), 11)

        # First two entries must be the original 2021 Sysmon security events (NOT 2026 analyst time!).
        self.assertEqual(items[0]["source_category"], "security_event")
        self.assertEqual(items[1]["source_category"], "security_event")
        self.assertTrue(items[0]["event_timestamp"].startswith("2021-02-03"))
        self.assertTrue(items[0]["metadata"]["wazuh_indexed_timestamp"].startswith("2026-12-29"))
        self.assertEqual(items[0]["metadata"]["source_computer"], "win-dc-262.attackrange.local")
        self.assertEqual(items[0]["metadata"]["collecting_agent_name"], "GooningMachine")

        # Confirm monotonic timestamp ordering
        timestamps = [e["event_timestamp"] for e in items]
        self.assertEqual(timestamps, sorted(timestamps))

        # Future Phase 4D response_* event is cleanly categorized
        self.assertEqual(items[-1]["source_category"], "response_action")
        self.assertEqual(items[-1]["event_type"], "response_simulated")

        # include_security_events=false returns only analyst/response entries
        tl_no_sec = self.client.get(
            f"/api/v1/incidents/{inc_id}/timeline?include_security_events=false",
            headers=AUTH_HEADERS,
        ).json()
        self.assertTrue(
            all(e["source_category"] != "security_event" for e in tl_no_sec["items"])
        )

    def test_timeline_includes_linked_alert_status_history_only(self) -> None:
        inc_id = self._create_sample_incident()
        linked_alert = self.by_rid["205113"]
        unrelated_alert = self.by_rid["180245"]

        for st, actor, reason in (
            ("acknowledged", "analyst1", "Triaged TaskMgr alert"),
            ("investigating", "analyst2", "Inspecting dbgcore.DLL"),
            ("closed", "lead1", "Investigation completed"),
        ):
            r = self.client.patch(
                f"/api/v1/alerts/{linked_alert}",
                headers=AUTH_HEADERS,
                json={"status": st, "analyst": actor, "reason": reason},
            )
            self.assertEqual(r.status_code, 200)

        # Unrelated alert status change must NOT leak into this incident's timeline.
        r_other = self.client.patch(
            f"/api/v1/alerts/{unrelated_alert}",
            headers=AUTH_HEADERS,
            json={"status": "acknowledged", "analyst": "other_analyst", "reason": "Unrelated"},
        )
        self.assertEqual(r_other.status_code, 200)

        tl = self.client.get(
            f"/api/v1/incidents/{inc_id}/timeline?event_type=alert_status_changed",
            headers=AUTH_HEADERS,
        ).json()
        self.assertEqual(tl["total"], 3)
        items = tl["items"]
        self.assertEqual(
            [e["metadata"]["new_status"] for e in items],
            ["acknowledged", "investigating", "closed"],
        )
        self.assertEqual([e["actor"] for e in items], ["analyst1", "analyst2", "lead1"])
        self.assertTrue(all(e["metadata"]["alert_identity"] == linked_alert for e in items))
        self.assertTrue(all(e["source_category"] == "analyst_action" for e in items))
        timestamps = [e["event_timestamp"] for e in items]
        self.assertEqual(timestamps, sorted(timestamps))

    def test_audit_trail_completeness_and_append_only_triggers(self) -> None:
        inc_id = self._create_sample_incident()
        self.client.patch(
            f"/api/v1/incidents/{inc_id}",
            headers=AUTH_HEADERS,
            json={"updated_by": "analyst1", "status": "investigating", "assigned_to": "analyst2"},
        )
        self.client.post(
            f"/api/v1/incidents/{inc_id}/alerts",
            headers=AUTH_HEADERS,
            json={
                "alert_ids": [self.by_rid["204850"]],
                "added_by": "analyst2",
                "reason": "Same TaskMgr session",
            },
        )
        self.client.delete(
            f"/api/v1/incidents/{inc_id}/alerts/{self.by_rid['204850']}?removed_by=analyst2&reason=Noise",
            headers=AUTH_HEADERS,
        )
        note_id = self.client.post(
            f"/api/v1/incidents/{inc_id}/notes",
            headers=AUTH_HEADERS,
            json={"author": "analyst2", "content": "Note 1"},
        ).json()["note_id"]
        self.client.patch(
            f"/api/v1/incidents/{inc_id}/notes/{note_id}",
            headers=AUTH_HEADERS,
            json={"editor": "analyst2", "content": "Note 1 edited"},
        )
        self.client.delete(
            f"/api/v1/incidents/{inc_id}/notes/{note_id}?deleted_by=analyst2",
            headers=AUTH_HEADERS,
        )

        audit = self.client.get(f"/api/v1/incidents/{inc_id}/audit", headers=AUTH_HEADERS).json()
        actions = [e["action"] for e in audit["items"]]
        for expected in (
            "incident_created",
            "alert_linked",
            "status_changed",
            "assignment_changed",
            "alert_unlinked",
            "note_created",
            "note_updated",
            "note_deleted",
        ):
            self.assertIn(expected, actions)

        # API rejects mutating/deleting audit log
        self.assertEqual(
            self.client.delete(f"/api/v1/incidents/{inc_id}/audit", headers=AUTH_HEADERS).status_code,
            405,
        )
        self.assertEqual(
            self.client.patch(
                f"/api/v1/incidents/{inc_id}/audit", headers=AUTH_HEADERS, json={}
            ).status_code,
            405,
        )

        # DB triggers block direct UPDATE and DELETE on incident_audit_log
        conn = sqlite3.connect(str(self.db_path))
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE incident_audit_log SET actor = 'tamper'")
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM incident_audit_log")
        finally:
            conn.close()

    def test_evidence_viewer_preserves_raw_json_and_explicit_missing_fields(self) -> None:
        inc_id = self._create_sample_incident()

        ev_page = self.client.get(
            f"/api/v1/incidents/{inc_id}/evidence?limit=1&offset=0", headers=AUTH_HEADERS
        ).json()
        self.assertEqual(ev_page["total"], 2)
        self.assertEqual(len(ev_page["items"]), 1)

        ev_all = self.client.get(
            f"/api/v1/incidents/{inc_id}/evidence?limit=50&offset=0", headers=AUTH_HEADERS
        ).json()["items"]

        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            for item in ev_all:
                row = conn.execute(
                    "SELECT raw_json FROM alerts WHERE alert_identity = ?",
                    (item["alert_identity"],),
                ).fetchone()
                # Exact raw JSON preservation!
                self.assertEqual(item["raw_alert"], json.loads(row["raw_json"]))
                # Host vs collecting agent clearly separated
                self.assertEqual(item["source_computer"], "win-dc-262.attackrange.local")
                self.assertEqual(item["agent"]["agent_name"], "GooningMachine")
                # Event time vs indexed time clearly separated
                self.assertTrue(item["timestamps"]["original_event_timestamp"].startswith("2021-"))
                self.assertTrue(item["timestamps"]["wazuh_indexed_timestamp"].startswith("2026-"))
                # Sysmon service SID S-1-5-18 must NEVER appear as actor user_account
                self.assertNotEqual(item["process"]["user_account"], "S-1-5-18")
                # Absent optional fields stay explicit None (never invented)
                self.assertIsNone(item["process"]["parent_command_line"])
        finally:
            conn.close()

    def test_transaction_rollback_on_audit_failure(self) -> None:
        inc_id = self._create_sample_incident()

        with mock.patch(
            "wazuh_soar.api.investigation_repository.append_audit_event",
            side_effect=RuntimeError("simulated audit failure"),
        ):
            with self.assertRaises(RuntimeError):
                self.client.post(
                    f"/api/v1/incidents/{inc_id}/notes",
                    headers=AUTH_HEADERS,
                    json={"author": "analyst1", "content": "Must roll back"},
                )
            with self.assertRaises(RuntimeError):
                self.client.post(
                    f"/api/v1/incidents/{inc_id}/findings",
                    headers=AUTH_HEADERS,
                    json={
                        "analyst": "analyst1",
                        "finding_type": "observation",
                        "title": "Must roll back",
                        "description": "Should not commit",
                        "confidence": "low",
                    },
                )

        # Confirm zero notes/findings were persisted after rollback
        self.assertEqual(
            self.client.get(
                f"/api/v1/incidents/{inc_id}/notes?include_deleted=true", headers=AUTH_HEADERS
            ).json()["total"],
            0,
        )
        self.assertEqual(
            self.client.get(
                f"/api/v1/incidents/{inc_id}/findings", headers=AUTH_HEADERS
            ).json()["total"],
            0,
        )

    def test_missing_incident_and_invalid_ids_return_404(self) -> None:
        inc_id = self._create_sample_incident()
        self.assertEqual(
            self.client.get("/api/v1/incidents/INC-MISSING/notes", headers=AUTH_HEADERS).status_code,
            404,
        )
        self.assertEqual(
            self.client.get("/api/v1/incidents/INC-MISSING/findings", headers=AUTH_HEADERS).status_code,
            404,
        )
        self.assertEqual(
            self.client.get("/api/v1/incidents/INC-MISSING/timeline", headers=AUTH_HEADERS).status_code,
            404,
        )
        self.assertEqual(
            self.client.get("/api/v1/incidents/INC-MISSING/evidence", headers=AUTH_HEADERS).status_code,
            404,
        )
        self.assertEqual(
            self.client.get("/api/v1/incidents/INC-MISSING/audit", headers=AUTH_HEADERS).status_code,
            404,
        )
        self.assertEqual(
            self.client.get(
                f"/api/v1/incidents/{inc_id}/notes/NOTE-MISSING", headers=AUTH_HEADERS
            ).status_code,
            404,
        )
        self.assertEqual(
            self.client.patch(
                f"/api/v1/incidents/{inc_id}/findings/FIND-MISSING",
                headers=AUTH_HEADERS,
                json={"updated_by": "analyst1", "confidence": "high"},
            ).status_code,
            404,
        )


if __name__ == "__main__":
    unittest.main()
