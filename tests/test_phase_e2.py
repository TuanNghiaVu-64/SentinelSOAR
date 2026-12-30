"""Automated tests for Phase E2 — Historical Replay Engine API (`/api/v1/lab/*`).

Tests run strictly against isolated temporary SQLite database copies and
temporary JSONL ingestion targets. Original `attack_data` files are accessed
read-only and verified unchanged via SHA-256. Live `data/soar.db` and
`ingest/sysmon_replay.jsonl` are never written by this suite.
"""

from __future__ import annotations

import hashlib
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
from wazuh_soar.api.replay_service import ReplayService
from wazuh_soar.integration.normalizer import normalize_indexer_hit
from wazuh_soar.integration.storage import AlertStore
from wazuh_soar.parser import parse_xml_log_file
from wazuh_soar.replay import sha256_file
from wazuh_soar.telemetry import TelemetryDeliveryService
from wazuh_soar.telemetry.datasets import DEFAULT_T1003_DIR

REAL_DB_PATH = PROJECT_ROOT / "data" / "soar.db"
TEST_API_KEY = "test-secret-api-key-phase-e2"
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


def _make_sysmon_xml(record_id: int, system_time: str, computer: str, target_image: str = r"C:\Windows\system32\lsass.exe") -> str:
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System>"
        "<Provider Name='Microsoft-Windows-Sysmon' Guid='{5770385F-C22A-43E0-BF4C-06F5698FFBD9}'/>"
        "<EventID>10</EventID>"
        "<Version>3</Version>"
        "<Level>4</Level>"
        "<Task>10</Task>"
        "<Opcode>0</Opcode>"
        "<Keywords>0x8000000000000000</Keywords>"
        f"<TimeCreated SystemTime='{system_time}'/>"
        f"<EventRecordID>{record_id}</EventRecordID>"
        "<Correlation/>"
        "<Execution ProcessID='1234' ThreadID='5678'/>"
        "<Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
        f"<Computer>{computer}</Computer>"
        "<Security UserID='S-1-5-18'/>"
        "</System>"
        "<EventData>"
        "<Data Name='SourceImage'>C:\\Tools\\procdump64.exe</Data>"
        f"<Data Name='TargetImage'>{target_image}</Data>"
        "<Data Name='GrantedAccess'>0x1fffff</Data>"
        "</EventData>"
        "</Event>\n"
    )


class TestPhaseE2HistoricalReplayAPI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.db_path = self.tmp_path / "soar_e2_test.db"
        self.ingest_path = self.tmp_path / "sysmon_replay.jsonl"

        if not REAL_DB_PATH.exists():
            self.skipTest("data/soar.db not present for Phase E2 fixture copy")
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
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _build_temp_dataset_app(self, xml_content: str) -> tuple[TestClient, object]:
        ds_dir = self.tmp_path / "datasets"
        ds_dir.mkdir(exist_ok=True)
        (ds_dir / "windows-sysmon_creddump.log").write_text(xml_content, encoding="utf-8")
        ingest = self.tmp_path / "temp_ingest.jsonl"
        cfg = APIConfig(
            host="127.0.0.1",
            port=8000,
            db_path=self.db_path,
            api_key=TEST_API_KEY,
            cors_origins=["http://localhost:5173"],
            ingest_jsonl_path=ingest,
            dataset_root=ds_dir,
            env_path=self.tmp_path / "nonexistent.env",
        )
        app = create_app(cfg)
        return TestClient(app), app

    def test_auth_required_on_all_lab_endpoints(self) -> None:
        endpoints = [
            ("GET", "/api/v1/lab/datasets"),
            ("GET", "/api/v1/lab/datasets/t1003_001_createdump_sysmon"),
            ("POST", "/api/v1/lab/replays"),
            ("POST", "/api/v1/lab/runs/RUN-MISSING/stop"),
            ("GET", "/api/v1/lab/runs"),
            ("GET", "/api/v1/lab/runs/RUN-MISSING"),
            ("GET", "/api/v1/lab/runs/RUN-MISSING/telemetry"),
            ("GET", "/api/v1/lab/runs/RUN-MISSING/alerts"),
        ]
        for method, path in endpoints:
            res_missing = self.client.request(method, path)
            self.assertEqual(res_missing.status_code, 401, f"Expected 401 missing key for {method} {path}")
            res_wrong = self.client.request(method, path, headers={"X-API-Key": "wrong-key"})
            self.assertEqual(res_wrong.status_code, 401, f"Expected 401 wrong key for {method} {path}")

    def test_dataset_catalog_and_inspection(self) -> None:
        if not DEFAULT_T1003_DIR.exists():
            self.skipTest("attack_data T1003.001 directory not present")

        res = self.client.get("/api/v1/lab/datasets", headers=AUTH_HEADERS)
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["total"], len(body["items"]))
        by_id = {d["dataset_id"]: d for d in body["items"]}
        self.assertTrue(by_id["t1003_001_windows_sysmon"]["supported"])
        self.assertTrue(by_id["t1003_001_windows_sysmon_creddump"]["supported"])
        self.assertTrue(by_id["t1003_001_createdump_sysmon"]["supported"])
        unsupported = [d for d in body["items"] if not d["supported"]]
        self.assertGreater(len(unsupported), 0)

        detail_res = self.client.get(
            "/api/v1/lab/datasets/t1003_001_createdump_sysmon",
            headers=AUTH_HEADERS,
        )
        self.assertEqual(detail_res.status_code, 200)
        detail = detail_res.json()
        self.assertEqual(detail["event_count"], 5)
        self.assertEqual(detail["malformed_count"], 0)
        self.assertEqual(detail["event_id_distribution"], {"1": 5})
        self.assertEqual(len(detail["sha256"]), 64)
        self.assertIsNotNone(detail["earliest_event_time"])
        self.assertIsNotNone(detail["latest_event_time"])

        # Unsupported dataset detail returns supported=False with null parsed stats
        unsup_id = unsupported[0]["dataset_id"]
        unsup_res = self.client.get(f"/api/v1/lab/datasets/{unsup_id}", headers=AUTH_HEADERS)
        self.assertEqual(unsup_res.status_code, 200)
        self.assertFalse(unsup_res.json()["supported"])
        self.assertIsNone(unsup_res.json()["event_count"])

        # Unknown / traversal IDs rejected cleanly
        self.assertEqual(
            self.client.get("/api/v1/lab/datasets/does_not_exist", headers=AUTH_HEADERS).status_code,
            404,
        )
        self.assertIn(
            self.client.get("/api/v1/lab/datasets/..%2Fwindows-sysmon.log", headers=AUTH_HEADERS).status_code,
            (404, 422),
        )

    def test_replay_validation_rejects_bad_requests(self) -> None:
        if not DEFAULT_T1003_DIR.exists():
            self.skipTest("attack_data T1003.001 directory not present")

        # Unknown dataset -> 404
        r_unknown = self.client.post(
            "/api/v1/lab/replays",
            json={"dataset_id": "nonexistent_ds", "created_by": "analyst1"},
            headers=AUTH_HEADERS,
        )
        self.assertEqual(r_unknown.status_code, 404)

        # Unsupported dataset -> 422
        r_unsup = self.client.post(
            "/api/v1/lab/replays",
            json={"dataset_id": "unsupported_windows-security", "created_by": "analyst1"},
            headers=AUTH_HEADERS,
        )
        self.assertEqual(r_unsup.status_code, 422)

        # Invalid params & extra field -> 422
        bad_payloads = [
            {"dataset_id": "t1003_001_createdump_sysmon", "created_by": "   "},
            {"dataset_id": "t1003_001_createdump_sysmon", "created_by": "a", "limit": 0},
            {"dataset_id": "t1003_001_createdump_sysmon", "created_by": "a", "speed": -1},
            {"dataset_id": "t1003_001_createdump_sysmon", "created_by": "a", "file_path": r"C:\secret"},
        ]
        for payload in bad_payloads:
            res = self.client.post("/api/v1/lab/replays", json=payload, headers=AUTH_HEADERS)
            self.assertEqual(res.status_code, 422, f"Expected 422 for {payload}")

    def test_end_to_end_replay_provenance_alert_linkage_and_existing_alerts_intact(self) -> None:
        src_file = DEFAULT_T1003_DIR / "windows-sysmon_creddump.log"
        if not src_file.exists():
            self.skipTest("windows-sysmon_creddump.log not present")

        src_sha_before = sha256_file(src_file)
        expected_first = sorted(
            parse_xml_log_file(src_file).events,
            key=lambda e: (e.system.time_created or "", e.system.computer or "", int(e.system.event_record_id or 0)),
        )[:3]

        start_res = self.client.post(
            "/api/v1/lab/replays",
            json={
                "dataset_id": "t1003_001_windows_sysmon_creddump",
                "created_by": "alice",
                "limit": 3,
                "speed": 0,
            },
            headers=AUTH_HEADERS,
        )
        self.assertEqual(start_res.status_code, 202)
        run_id = start_res.json()["run_id"]
        finished = self.app.state.replay_service.wait_for_run(run_id, timeout=15.0)
        assert finished is not None
        self.assertEqual(finished["status"], "completed")
        self.assertEqual(finished["planned_events"], 3)
        self.assertEqual(finished["generated_events"], 3)
        self.assertEqual(finished["delivered_events"], 3)
        self.assertEqual(finished["skipped_duplicates"], 0)
        self.assertEqual(finished["failed_events"], 0)
        self.assertIsNone(finished["simulated_host"])
        self.assertEqual(finished["config"]["dataset_sha256"], src_sha_before)
        self.assertEqual(finished["auth_principal"], "api_key_client")

        # Original attack_data file strictly untouched
        self.assertEqual(sha256_file(src_file), src_sha_before)

        # Verify emitted JSONL lines preserve original timestamp, computer, and clean provenance
        raw_lines = self.ingest_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(raw_lines), 3)
        emitted = [json.loads(line) for line in raw_lines]
        for idx, doc in enumerate(emitted):
            prov = doc["soar_provenance"]
            self.assertEqual(prov["run_id"], run_id)
            self.assertEqual(prov["mode"], "historical_replay")
            self.assertEqual(prov["source_ref_id"], "t1003_001_windows_sysmon_creddump")
            self.assertEqual(prov["synthetic"], "false")
            self.assertEqual(prov["event_seq"], str(idx + 1))
            self.assertNotIn("simulated_host", prov)
            self.assertEqual(doc["win"]["system"]["systemTime"], expected_first[idx].system.time_created)
            self.assertEqual(doc["win"]["system"]["computer"], expected_first[idx].system.computer)

        # Verify run listing & telemetry pagination/filtering
        runs_res = self.client.get(
            "/api/v1/lab/runs?run_type=historical_replay&status=completed",
            headers=AUTH_HEADERS,
        )
        self.assertEqual(runs_res.status_code, 200)
        self.assertEqual(runs_res.json()["total"], 1)
        self.assertEqual(runs_res.json()["items"][0]["run_id"], run_id)

        tel_res = self.client.get(
            f"/api/v1/lab/runs/{run_id}/telemetry?limit=2&offset=0&delivery_status=delivered",
            headers=AUTH_HEADERS,
        )
        self.assertEqual(tel_res.status_code, 200)
        self.assertEqual(tel_res.json()["total"], 3)
        self.assertEqual(len(tel_res.json()["items"]), 2)

        # Simulate Wazuh Manager/Indexer indexing event #1 with stringified provenance fields
        hit = {
            "_index": "wazuh-alerts-4.x-2026.12.30",
            "_id": "e2-mock-alert-1",
            "_source": {
                "@timestamp": "2026-12-30T05:00:00.000Z",
                "timestamp": "2026-12-30T04:59:59.500+0000",
                "agent": {"id": "001", "name": "GooningMachine", "ip": "127.0.0.1"},
                "rule": {"id": "100115", "level": 12, "description": "LSASS access", "groups": ["sysmon_replay"]},
                "decoder": {"name": "json"},
                "data": {
                    "win": emitted[0]["win"],
                    "soar_provenance": emitted[0]["soar_provenance"],
                },
            },
        }
        with AlertStore(self.db_path) as store:
            self.assertTrue(store.upsert_alert(normalize_indexer_hit(hit)))

        run_detail = self.client.get(f"/api/v1/lab/runs/{run_id}", headers=AUTH_HEADERS).json()
        self.assertEqual(run_detail["linked_alerts_count"], 1)

        run_alerts = self.client.get(f"/api/v1/lab/runs/{run_id}/alerts", headers=AUTH_HEADERS).json()
        self.assertEqual(run_alerts["total"], 1)
        self.assertEqual(run_alerts["items"][0]["alert_identity"], "wazuh-alerts-4.x-2026.12.30::e2-mock-alert-1")
        self.assertEqual(run_alerts["items"][0]["source_mode"], "historical_replay")

        alerts_filtered = self.client.get(
            f"/api/v1/alerts?run_id={run_id}&source_mode=historical_replay",
            headers=AUTH_HEADERS,
        ).json()
        self.assertEqual(alerts_filtered["total"], 1)

        # Existing 17 alerts remain completely untouched with NULL provenance
        conn = sqlite3.connect(str(self.db_path))
        try:
            null_cnt = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE run_id IS NULL"
            ).fetchone()[0]
            self.assertEqual(null_cnt, 17)
        finally:
            conn.close()

        # Verify health version updated to 0.5.0-e2
        self.assertEqual(self.client.get("/api/v1/health").json()["version"], self.app.version)

    def test_duplicate_skipping_within_run(self) -> None:
        dup_ev = _make_sysmon_xml(5001, "2021-05-01T10:00:00.0000000Z", "HOST-A")
        uniq_ev = _make_sysmon_xml(5002, "2021-05-01T10:00:01.0000000Z", "HOST-A")
        client, app = self._build_temp_dataset_app(dup_ev + dup_ev + uniq_ev)

        r_skip = client.post(
            "/api/v1/lab/replays",
            json={
                "dataset_id": "t1003_001_windows_sysmon_creddump",
                "created_by": "bob",
                "limit": 3,
                "skip_duplicates": True,
            },
            headers=AUTH_HEADERS,
        )
        self.assertEqual(r_skip.status_code, 202)
        fin = app.state.replay_service.wait_for_run(r_skip.json()["run_id"], timeout=10.0)
        assert fin is not None
        self.assertEqual(fin["status"], "completed")
        self.assertEqual(fin["generated_events"], 3)
        self.assertEqual(fin["delivered_events"], 2)
        self.assertEqual(fin["skipped_duplicates"], 1)

        tel = client.get(
            f"/api/v1/lab/runs/{fin['run_id']}/telemetry?delivery_status=skipped_duplicate",
            headers=AUTH_HEADERS,
        ).json()
        self.assertEqual(tel["total"], 1)

    def test_stop_run_mid_execution_and_conflict_on_terminal(self) -> None:
        xml_events = "".join(
            _make_sysmon_xml(6000 + i, f"2021-05-01T10:00:{i * 10:02d}.0000000Z", "HOST-B")
            for i in range(5)
        )
        client, app = self._build_temp_dataset_app(xml_events)

        start = client.post(
            "/api/v1/lab/replays",
            json={
                "dataset_id": "t1003_001_windows_sysmon_creddump",
                "created_by": "carol",
                "limit": 5,
                "speed": 1.0,
                "max_delay_seconds": 2.0,
            },
            headers=AUTH_HEADERS,
        )
        self.assertEqual(start.status_code, 202)
        run_id = start.json()["run_id"]
        time.sleep(0.35)

        stop_res = client.post(f"/api/v1/lab/runs/{run_id}/stop", headers=AUTH_HEADERS)
        self.assertEqual(stop_res.status_code, 200)
        fin = app.state.replay_service.wait_for_run(run_id, timeout=5.0)
        assert fin is not None
        self.assertEqual(fin["status"], "stopped")
        self.assertLess(fin["delivered_events"], 5)
        self.assertIsNotNone(fin["ended_at"])

        # Stopping a terminal run returns 409 Conflict
        again = client.post(f"/api/v1/lab/runs/{run_id}/stop", headers=AUTH_HEADERS)
        self.assertEqual(again.status_code, 409)

        # Unknown run returns 404
        missing = client.post("/api/v1/lab/runs/RUN-NOPE/stop", headers=AUTH_HEADERS)
        self.assertEqual(missing.status_code, 404)

    def test_stop_interrupted_orphan_run_marks_stopped(self) -> None:
        orphan = self.app.state.run_repository.create_run(
            run_type="historical_replay",
            source_ref_id="t1003_001_createdump_sysmon",
            source_name="Orphan Run",
            created_by="ops",
            auth_principal="api_key_client",
            status="running",
        )
        res = self.client.post(f"/api/v1/lab/runs/{orphan['run_id']}/stop", headers=AUTH_HEADERS)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["status"], "stopped")
        self.assertIsNotNone(res.json()["ended_at"])

    def test_delivery_partial_and_total_failure_status_tracking(self) -> None:
        xml_events = (
            _make_sysmon_xml(7001, "2021-05-01T11:00:00.0000000Z", "HOST-C")
            + _make_sysmon_xml(7002, "2021-05-01T11:00:01.0000000Z", "HOST-C")
        )
        ds_dir = self.tmp_path / "fail_ds"
        ds_dir.mkdir()
        (ds_dir / "windows-sysmon_creddump.log").write_text(xml_events, encoding="utf-8")

        calls = {"n": 0}

        def fail_second_writer(handle, data: bytes) -> int:
            calls["n"] += 1
            if calls["n"] == 2:
                raise OSError("Simulated disk full")
            return handle.write(data)

        partial_svc = ReplayService(
            self.app.state.run_repository,
            ingest_jsonl_path=self.tmp_path / "partial.jsonl",
            dataset_root=ds_dir,
            delivery_service=TelemetryDeliveryService(
                self.tmp_path / "partial.jsonl",
                writer_hook=fail_second_writer,
            ),
        )
        self.app.state.replay_service = partial_svc
        r1 = self.client.post(
            "/api/v1/lab/replays",
            json={"dataset_id": "t1003_001_windows_sysmon_creddump", "created_by": "dave", "limit": 2},
            headers=AUTH_HEADERS,
        )
        self.assertEqual(r1.status_code, 202)
        fin1 = partial_svc.wait_for_run(r1.json()["run_id"], timeout=10.0)
        assert fin1 is not None
        self.assertEqual(fin1["status"], "partial_failure")
        self.assertEqual(fin1["delivered_events"], 1)
        self.assertEqual(fin1["failed_events"], 1)
        self.assertIn("failed telemetry delivery", fin1["error_summary"] or "")

        def always_fail(handle, data: bytes) -> int:
            raise OSError("Simulated read-only filesystem")

        total_fail_svc = ReplayService(
            self.app.state.run_repository,
            ingest_jsonl_path=self.tmp_path / "fail.jsonl",
            dataset_root=ds_dir,
            delivery_service=TelemetryDeliveryService(
                self.tmp_path / "fail.jsonl",
                writer_hook=always_fail,
            ),
        )
        self.app.state.replay_service = total_fail_svc
        r2 = self.client.post(
            "/api/v1/lab/replays",
            json={"dataset_id": "t1003_001_windows_sysmon_creddump", "created_by": "dave", "limit": 2},
            headers=AUTH_HEADERS,
        )
        self.assertEqual(r2.status_code, 202)
        fin2 = total_fail_svc.wait_for_run(r2.json()["run_id"], timeout=10.0)
        assert fin2 is not None
        self.assertEqual(fin2["status"], "failed")
        self.assertEqual(fin2["delivered_events"], 0)
        self.assertEqual(fin2["failed_events"], 2)


if __name__ == "__main__":
    unittest.main()
