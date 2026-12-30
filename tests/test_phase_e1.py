"""Comprehensive automated tests for Phase E1:
- Migration 5 idempotency & existing 17 alerts preserve NULL provenance + raw_json
- Provenance separation (run_id, source_mode, source_ref_id, event_fingerprint)
- Indexer `_index::_id` identity preservation
- Unique per-run simulated hostname generation
- Ambiguous/contradictory provenance rejection
- Thread + REAL cross-process concurrent delivery locking (zero interleaved lines)
- Partial write rollback & unterminated-line protection
- Duplicate delivery prevention
- Interrupted run tracking (`paused`, `stopped`, `partial_failure`, `failed`)
- EID 1 (`image`) & EID 11 (`targetFilename`) normalization fallbacks
- Alert API `run_id`/`source_mode` filters & `HealthResponse.version` fix
- Read-only T1003.001 dataset discovery
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import subprocess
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
from wazuh_soar.api.run_repository import RunRepository
from wazuh_soar.integration.normalizer import normalize_indexer_hit
from wazuh_soar.integration.storage import AlertStore
from wazuh_soar.telemetry import (
    DeliveryError,
    TelemetryDeliveryService,
    build_provenance_envelope,
    compute_event_fingerprint,
    discover_t1003_datasets,
    extract_provenance_from_alert,
    generate_run_hostname,
    generate_run_id,
)

REAL_DB_PATH = PROJECT_ROOT / "data" / "soar.db"
TEST_API_KEY = "test-secret-api-key-phase-e1"
AUTH_HEADERS = {"X-API-Key": TEST_API_KEY}


def _make_sample_doc(run_id: str, seq: int, mode: str = "synthetic_simulation") -> dict:
    host = generate_run_hostname(run_id)
    win = {
        "system": {
            "providerName": "Microsoft-Windows-Sysmon",
            "eventID": "10",
            "systemTime": "2026-12-30T04:30:00.0000000Z",
            "eventRecordID": str(900000 + seq),
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "computer": host,
            "securityUserID": "S-1-5-18",
        },
        "eventdata": {
            "sourceImage": r"C:\Tools\procdump64.exe",
            "targetImage": r"C:\Windows\system32\lsass.exe",
            "grantedAccess": "0x1fffff",
        },
    }
    fp = compute_event_fingerprint(win)
    prov = build_provenance_envelope(
        run_id=run_id,
        mode=mode,
        source_ref_id="syn_lsass_test" if mode == "synthetic_simulation" else "t1003_001_windows_sysmon",
        event_seq=seq,
        synthetic=(mode == "synthetic_simulation"),
        fingerprint=fp,
        simulated_host=host,
    )
    return {"win": win, "soar_provenance": prov}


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


class TestProvenanceAndHostname(unittest.TestCase):
    def test_unique_per_run_hostname_and_envelope_separation(self) -> None:
        r1 = generate_run_id()
        r2 = generate_run_id()
        self.assertNotEqual(r1, r2)
        h1 = generate_run_hostname(r1)
        h2 = generate_run_hostname(r2)
        self.assertTrue(h1.startswith("sim-win-") and h1.endswith(".lab.local"))
        self.assertEqual(h1, generate_run_hostname(r1))  # deterministic per run
        self.assertNotEqual(h1, h2)

        doc = _make_sample_doc(r1, 1, "synthetic_simulation")
        prov = doc["soar_provenance"]
        # All provenance scalars must be strings for Wazuh JSON decoder consistency.
        self.assertTrue(all(isinstance(v, str) for v in prov.values()))
        # All 4 provenance concepts remain distinct.
        self.assertNotEqual(prov["run_id"], prov["mode"])
        self.assertNotEqual(prov["run_id"], prov["source_ref_id"])
        self.assertNotEqual(prov["run_id"], prov["fingerprint"])

    def test_rejects_ambiguous_or_contradictory_provenance(self) -> None:
        with self.assertRaises(ValueError):
            build_provenance_envelope(
                run_id="RUN-1",
                mode="historical_replay",
                source_ref_id="ds1",
                event_seq=1,
                synthetic=True,
                fingerprint="abc",
            )
        with self.assertRaises(ValueError):
            build_provenance_envelope(
                run_id="RUN-1",
                mode="synthetic_simulation",
                source_ref_id="sc1",
                event_seq=1,
                synthetic=False,
                fingerprint="abc",
            )

        # Contradictory alert source yields all-NULL provenance instead of guessing.
        ambiguous_source = {
            "data": {
                "soar_provenance": {"run_id": "RUN-1", "mode": "synthetic_simulation", "synthetic": "false"},
            }
        }
        self.assertIsNone(extract_provenance_from_alert(ambiguous_source).source_mode)

        mixed_source = {
            "data": {
                "soar_provenance": {"run_id": "RUN-1", "mode": "synthetic_simulation", "synthetic": "true"},
                "soar_replay": {"fingerprint": "legacy-fp"},
            }
        }
        self.assertIsNone(extract_provenance_from_alert(mixed_source).run_id)


class TestDeliveryConcurrencyAndSafety(unittest.TestCase):
    def test_concurrent_threads_and_cross_process_writes_never_interleave(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "sysmon_replay.jsonl"
            svc = TelemetryDeliveryService(target)

            # 1. Cross-thread contention (4 threads x 15 events = 60 lines)
            errors: list[Exception] = []

            def thread_worker(tid: int) -> None:
                try:
                    rid = f"RUN-THREAD-{tid:02d}"
                    for seq in range(1, 16):
                        res = svc.deliver_event(_make_sample_doc(rid, seq))
                        self.assertEqual(res.status, "delivered")
                except Exception as exc:  # pragma: no cover
                    errors.append(exc)

            threads = [threading.Thread(target=thread_worker, args=(i,)) for i in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10)
            self.assertEqual(errors, [])

            # 2. Real cross-process contention (3 subprocesses x 15 events = 45 lines)
            child_code = (
                "import sys; from pathlib import Path; "
                f"sys.path.insert(0, {str(SRC_DIR)!r}); "
                "from wazuh_soar.telemetry import TelemetryDeliveryService, build_provenance_envelope, compute_event_fingerprint, generate_run_hostname; "
                f"svc = TelemetryDeliveryService(Path({str(target)!r})); "
                "rid = f'RUN-PROC-{sys.argv[1]}'; "
                "host = generate_run_hostname(rid); "
                "[\n"
                "  (lambda w: (\n"
                "    svc.deliver_event({'win': w, 'soar_provenance': build_provenance_envelope(run_id=rid, mode='synthetic_simulation', source_ref_id='sc1', event_seq=s, synthetic=True, fingerprint=compute_event_fingerprint(w), simulated_host=host)})\n"
                "  ))({'system': {'eventID': '10', 'computer': host, 'eventRecordID': str(s)}, 'eventdata': {'targetImage': 'lsass.exe'}})\n"
                "  for s in range(1, 16)\n"
                "]"
            )
            procs = [
                subprocess.Popen([sys.executable, "-c", child_code, str(i)])
                for i in range(3)
            ]
            for p in procs:
                self.assertEqual(p.wait(timeout=15), 0)

            raw_lines = target.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(raw_lines), 105)
            for line in raw_lines:
                parsed = json.loads(line)
                self.assertIn("win", parsed)
                self.assertIn("soar_provenance", parsed)

    def test_duplicate_prevention_partial_write_rollback_and_unterminated_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "ingest.jsonl"
            svc = TelemetryDeliveryService(target)
            seen: set[str] = set()

            doc = _make_sample_doc("RUN-DUP-01", 1)
            r1 = svc.deliver_event(doc, seen_fingerprints=seen)
            r2 = svc.deliver_event(doc, seen_fingerprints=seen)
            self.assertEqual(r1.status, "delivered")
            self.assertEqual(r2.status, "skipped_duplicate")
            self.assertEqual(len(target.read_text(encoding="utf-8").splitlines()), 1)

            # Simulate partial write failure -> MUST roll back cleanly (still 1 intact line)
            def partial_writer(handle, data: bytes) -> int:
                handle.write(data[:15])
                return 15

            failing_svc = TelemetryDeliveryService(target, writer_hook=partial_writer)
            doc2 = _make_sample_doc("RUN-DUP-01", 2)
            rf = failing_svc.deliver_event(doc2)
            self.assertEqual(rf.status, "failed")
            self.assertIn("rolled back", rf.error or "")
            lines_after = target.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines_after), 1)
            json.loads(lines_after[0])  # still valid JSON

            # Reject synthetic event carrying legacy soar_replay
            bad_doc = _make_sample_doc("RUN-BAD-01", 1)
            bad_doc["soar_replay"] = {"fingerprint": "x"}
            with self.assertRaises(DeliveryError):
                svc.deliver_event(bad_doc)

            # Refuse append if file ends with unterminated line
            target.write_text('{"incomplete": true', encoding="utf-8")
            ru = svc.deliver_event(doc2)
            self.assertEqual(ru.status, "failed")
            self.assertIn("incomplete/unterminated", ru.error or "")


class TestMigration5NormalizerAndApiFilters(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.db_path = self.tmp_path / "soar_e1_test.db"
        if not REAL_DB_PATH.exists():
            self.skipTest("data/soar.db not present for Phase E1 fixture copy")
        shutil.copy2(REAL_DB_PATH, self.db_path)
        self.raw_digest_before = _alerts_raw_digest(self.db_path)

        self.cfg = APIConfig(
            host="127.0.0.1",
            port=8000,
            db_path=self.db_path,
            api_key=TEST_API_KEY,
            cors_origins=["http://localhost:5173"],
            env_path=self.tmp_path / "nonexistent.env",
        )
        self.app = create_app(self.cfg)
        # Confirm idempotent re-run of Migration 5
        create_app(self.cfg)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_migration5_preserves_existing_alerts_with_null_run_id_and_raw_json(self) -> None:
        self.assertGreaterEqual(get_schema_version(self.db_path), 5)
        self.assertEqual(_alerts_raw_digest(self.db_path), self.raw_digest_before)

        conn = sqlite3.connect(str(self.db_path))
        try:
            cnt = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            self.assertEqual(cnt, 17)
            null_runs = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE run_id IS NULL AND source_mode IS NULL AND source_ref_id IS NULL"
            ).fetchone()[0]
            self.assertEqual(null_runs, 17)
        finally:
            conn.close()

    def test_normalizer_eid1_eid11_provenance_and_indexer_identity_preserved(self) -> None:
        # Synthetic EID 1 hit with soar_provenance
        doc1 = {
            "_index": "wazuh-alerts-4.x-2026.12.30",
            "_id": "syn-hit-1",
            "_source": {
                "@timestamp": "2026-12-30T04:30:05.000Z",
                "timestamp": "2026-12-30T04:30:04.900+0000",
                "agent": {"id": "001", "name": "GooningMachine", "ip": "127.0.0.1"},
                "rule": {"id": "100132", "level": 12, "description": "Creddump cmd", "groups": ["sysmon_replay"]},
                "decoder": {"name": "json"},
                "data": {
                    "win": {
                        "system": {
                            "eventID": "1",
                            "systemTime": "2026-12-30T04:30:00.0000000Z",
                            "computer": "sim-win-abc12345.lab.local",
                        },
                        "eventdata": {
                            "image": r"C:\Tools\mimikatz.exe",
                            "commandLine": "mimikatz.exe sekurlsa::logonpasswords",
                        },
                    },
                    "soar_provenance": {
                        "run_id": "RUN-20261230-ABC12345",
                        "mode": "synthetic_simulation",
                        "source_ref_id": "syn_cmd_creddump",
                        "event_seq": "1",
                        "synthetic": "true",
                        "fingerprint": "fp-syn-1",
                    },
                },
            },
        }
        # Legacy EID 11 hit with soar_replay only (no run_id!)
        doc2 = {
            "_index": "wazuh-alerts-4.x-2026.12.30",
            "_id": "leg-hit-2",
            "_source": {
                "@timestamp": "2026-12-30T04:31:00.000Z",
                "rule": {"id": "100142", "level": 10, "description": "Dump file", "groups": ["sysmon_replay"]},
                "data": {
                    "win": {
                        "system": {"eventID": "11", "systemTime": "2021-02-03T21:34:57.000Z"},
                        "eventdata": {"targetFilename": r"C:\Temp\lsass.DMP"},
                    },
                    "soar_replay": {"fingerprint": "fp-leg-2"},
                },
            },
        }
        n1 = normalize_indexer_hit(doc1)
        n2 = normalize_indexer_hit(doc2)

        # Indexer identity `_index::_id` strictly preserved!
        self.assertEqual(n1.alert_identity, "wazuh-alerts-4.x-2026.12.30::syn-hit-1")
        self.assertEqual(n1.source_image, r"C:\Tools\mimikatz.exe")
        self.assertEqual(n1.run_id, "RUN-20261230-ABC12345")
        self.assertEqual(n1.source_mode, "synthetic_simulation")
        self.assertEqual(n1.source_ref_id, "syn_cmd_creddump")
        self.assertEqual(n1.event_fingerprint, "fp-syn-1")
        # Original event time kept separate from indexed time
        self.assertNotEqual(n1.event_timestamp, n1.indexed_timestamp)

        self.assertEqual(n2.target_image, r"C:\Temp\lsass.DMP")
        self.assertIsNone(n2.run_id)
        self.assertEqual(n2.source_mode, "historical_replay")
        self.assertIsNone(n2.source_ref_id)
        self.assertEqual(n2.event_fingerprint, "fp-leg-2")

        with AlertStore(self.db_path) as store:
            self.assertTrue(store.upsert_alert(n1))
            self.assertTrue(store.upsert_alert(n2))

        # Verify API filters & HealthResponse.version fix
        f_syn = self.client.get(
            "/api/v1/alerts?run_id=RUN-20261230-ABC12345&source_mode=synthetic_simulation",
            headers=AUTH_HEADERS,
        ).json()
        self.assertEqual(f_syn["total"], 1)
        self.assertEqual(f_syn["items"][0]["alert_identity"], n1.alert_identity)

        health = self.client.get("/api/v1/health").json()
        self.assertEqual(health["version"], self.app.version)

    def test_run_repository_and_interrupted_run_tracking(self) -> None:
        repo = RunRepository(self.db_path)
        run = repo.create_run(
            run_type="synthetic_simulation",
            source_ref_id="syn_lsass_test",
            source_name="Synthetic LSASS Test",
            created_by="analyst1",
            auth_principal="api_key_client",
            planned_events=3,
        )
        self.assertTrue(run["simulated_host"].startswith("sim-win-"))
        doc = _make_sample_doc(run["run_id"], 1)
        repo.record_telemetry(
            run_id=run["run_id"],
            event_seq=1,
            event_fingerprint=doc["soar_provenance"]["fingerprint"],
            event_id="10",
            event_timestamp=doc["win"]["system"]["systemTime"],
            generated_at=doc["soar_provenance"]["emitted_at"],
            source_computer=run["simulated_host"],
            delivery_status="delivered",
            payload=doc,
        )
        repo.record_telemetry(
            run_id=run["run_id"],
            event_seq=2,
            event_fingerprint="fp-fail",
            event_id="10",
            event_timestamp=doc["win"]["system"]["systemTime"],
            generated_at=doc["soar_provenance"]["emitted_at"],
            source_computer=run["simulated_host"],
            delivery_status="failed",
            payload=doc,
            delivery_error="Simulated disk full",
        )
        interrupted = repo.finish_run(
            run["run_id"], status="partial_failure", error_summary="Stopped after failure"
        )
        assert interrupted is not None
        self.assertEqual(interrupted["status"], "partial_failure")
        self.assertEqual(interrupted["generated_events"], 2)
        self.assertEqual(interrupted["delivered_events"], 1)
        self.assertEqual(interrupted["failed_events"], 1)
        self.assertIsNotNone(interrupted["ended_at"])
        self.assertEqual(len(repo.list_telemetry(run["run_id"])), 2)

    def test_dataset_discovery_flags_unsupported_formats(self) -> None:
        datasets = discover_t1003_datasets()
        if not datasets:
            self.skipTest("attack_data T1003.001 folder not accessible")
        by_name = {d.filename: d for d in datasets}
        self.assertTrue(by_name["windows-sysmon.log"].supported)
        self.assertTrue(by_name["windows-sysmon_creddump.log"].supported)
        self.assertTrue(by_name["createdump_windows-sysmon.log"].supported)
        self.assertFalse(by_name["windows-security.log"].supported)
        self.assertFalse(by_name["crowdstrike_falcon.log"].supported)


if __name__ == "__main__":
    unittest.main()
