"""Automated tests for Phase 4A FastAPI backend, auth, migrations, and alert management."""

from __future__ import annotations

import json
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.api.app import create_app
from wazuh_soar.api.config import APIConfig
from wazuh_soar.api.database import get_schema_version, run_safe_migrations
from wazuh_soar.integration.config import IndexerConfig

PHASE2_FIXTURE = PROJECT_ROOT / "docs" / "archive" / "evidence" / "phase2_indexer_alerts.json"
PHASE36A_FIXTURE = PROJECT_ROOT / "docs" / "archive" / "evidence" / "phase3_6a_live_alerts.json"
REAL_DB_PATH = PROJECT_ROOT / "data" / "soar.db"
TEST_API_KEY = "test-secret-api-key-phase4a"
AUTH_HEADERS = {"X-API-Key": TEST_API_KEY}


def _load_fixture_hits() -> List[Dict[str, Any]]:
    p2 = json.loads(PHASE2_FIXTURE.read_text(encoding="utf-8-sig"))
    p36a = json.loads(PHASE36A_FIXTURE.read_text(encoding="utf-8-sig"))
    return p2 + p36a


class FakeSyncClient:
    """In-memory Indexer double supporting health checks, rule.groups filter, and search_after."""

    def __init__(self, hits: List[Dict[str, Any]]) -> None:
        self.hits = list(hits)
        self.last_queries: List[Dict[str, Any]] = []

    def health_check(self) -> Dict[str, Any]:
        return {"cluster_name": "test-wazuh", "version": {"number": "7.10.2"}}

    def search_alerts_page(
        self,
        body: Dict[str, Any],
        *,
        index_pattern: Optional[str] = None,
    ) -> Dict[str, Any]:
        self.last_queries.append(body)
        filtered = list(self.hits)
        for flt in body.get("query", {}).get("bool", {}).get("filter", []):
            if "terms" in flt and "rule.groups" in flt["terms"]:
                wanted = set(flt["terms"]["rule.groups"])
                filtered = [
                    h
                    for h in filtered
                    if wanted.intersection(h["_source"].get("rule", {}).get("groups", []))
                ]
            if "range" in flt and "@timestamp" in flt["range"]:
                rng = flt["range"]["@timestamp"]
                if "gte" in rng:
                    filtered = [
                        h for h in filtered if h["_source"]["@timestamp"] >= rng["gte"]
                    ]
                if "lte" in rng:
                    filtered = [
                        h for h in filtered if h["_source"]["@timestamp"] <= rng["lte"]
                    ]

        def sort_key(h: Dict[str, Any]) -> tuple[str, str]:
            return (h["_source"]["@timestamp"], h["_id"])

        filtered.sort(key=sort_key)
        sa = body.get("search_after")
        if sa:
            filtered = [h for h in filtered if sort_key(h) > (sa[0], sa[1])]

        size = int(body.get("size", 100))
        page = filtered[:size]
        out_hits = []
        for h in page:
            copy_h = dict(h)
            copy_h["sort"] = [h["_source"]["@timestamp"], h["_id"]]
            out_hits.append(copy_h)
        return {
            "hits": {
                "total": {"value": len(filtered), "relation": "eq"},
                "hits": out_hits,
            }
        }


def _dummy_indexer_config(ca_path: Path) -> IndexerConfig:
    return IndexerConfig(
        url="https://127.0.0.1:9200",
        username="test-user",
        password="super-secret-password-must-never-leak",
        ca_cert_path=ca_path,
        tls_server_name="wazuh.indexer",
        allow_legacy_ca_key_usage=True,
    )


class TestPhase4AAPI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.db_path = self.tmp_path / "soar_test.db"
        self.ca_path = self.tmp_path / "root-ca.pem"
        self.ca_path.write_text("dummy-ca", encoding="utf-8")

        # Start from a copy of the real Phase 3 DB when present to verify preservation!
        if REAL_DB_PATH.exists():
            shutil.copy2(REAL_DB_PATH, self.db_path)

        self.fake_client = FakeSyncClient(_load_fixture_hits())
        self.api_cfg = APIConfig(
            host="127.0.0.1",
            port=8000,
            db_path=self.db_path,
            api_key=TEST_API_KEY,
            cors_origins=["http://localhost:5173"],
            default_sync_rule_groups=["sysmon_replay"],
            env_path=self.tmp_path / "nonexistent.env",
        )
        self.app = create_app(
            self.api_cfg,
            indexer_config_loader=lambda: _dummy_indexer_config(self.ca_path),
            indexer_client_factory=lambda _cfg: self.fake_client,
        )
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_health_endpoint_reports_db_and_indexer_without_secrets(self) -> None:
        resp = self.client.get("/api/v1/health")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["database"]["status"], "ok")
        self.assertGreaterEqual(body["database"]["schema_version"], 1)
        self.assertEqual(body["indexer"]["status"], "ok")
        self.assertEqual(body["indexer"]["cluster_name"], "test-wazuh")
        self.assertNotIn("super-secret-password-must-never-leak", resp.text)
        self.assertNotIn(TEST_API_KEY, resp.text)

    def test_api_key_authentication_and_cors_validation(self) -> None:
        self.assertEqual(self.client.get("/api/v1/alerts").status_code, 401)
        self.assertEqual(
            self.client.get("/api/v1/alerts", headers={"X-API-Key": "wrong"}).status_code,
            401,
        )
        # Fail-closed when SOAR_API_KEY is missing.
        unauth_app = create_app(
            APIConfig(db_path=self.tmp_path / "no_key.db", api_key=None),
            indexer_config_loader=lambda: _dummy_indexer_config(self.ca_path),
            indexer_client_factory=lambda _cfg: self.fake_client,
        )
        self.assertEqual(TestClient(unauth_app).get("/api/v1/alerts").status_code, 503)

        # Wildcard CORS rejected.
        with self.assertRaises(ValueError):
            APIConfig(cors_origins=["*"])

    def test_existing_phase3_records_preserved_and_migrations_idempotent(self) -> None:
        # Running migrations a second time must be a safe no-op.
        v1 = get_schema_version(self.db_path)
        v2 = run_safe_migrations(self.db_path)
        self.assertEqual(v1, v2)

        conn = sqlite3.connect(str(self.db_path))
        try:
            cp = conn.execute("SELECT COUNT(*) FROM poll_checkpoints").fetchone()[0]
            self.assertGreaterEqual(cp, 1)
            if REAL_DB_PATH.exists():
                p3_id = "wazuh-alerts-4.x-2026.12.29::cD4EwaIBpkEhI5yTyrbo"
                row = conn.execute(
                    "SELECT rule_id, event_record_id FROM alerts WHERE alert_identity = ?",
                    (p3_id,),
                ).fetchone()
                self.assertEqual(row, ("100115", "5435"))
        finally:
            conn.close()

    def test_sync_all_17_deduplication_and_filtering_pagination(self) -> None:
        # Use a clean DB so this test does not depend on the live DB's checkpoint cursor.
        fresh_db = self.tmp_path / "fresh_sync.db"
        fresh_app = create_app(
            APIConfig(
                host="127.0.0.1",
                port=8000,
                db_path=fresh_db,
                api_key=TEST_API_KEY,
                cors_origins=["http://localhost:5173"],
                default_sync_rule_groups=["sysmon_replay"],
                env_path=self.tmp_path / "nonexistent.env",
            ),
            indexer_config_loader=lambda: _dummy_indexer_config(self.ca_path),
            indexer_client_factory=lambda _cfg: self.fake_client,
        )
        client = TestClient(fresh_app)

        # Sync #1: initial full sync fetches and inserts all 17 sysmon_replay alerts.
        s1 = client.post("/api/v1/alerts/sync", headers=AUTH_HEADERS, json={})
        self.assertEqual(s1.status_code, 200)
        d1 = s1.json()
        self.assertEqual(d1["rule_groups_applied"], ["sysmon_replay"])
        self.assertEqual(d1["fetched_count"], 17)
        self.assertEqual(d1["inserted_count"], 17)
        self.assertEqual(d1["duplicate_count"], 0)
        self.assertEqual(d1["total_alerts_in_db"], 17)

        # Confirm the outgoing query actually enforced rule.groups = sysmon_replay.
        filters = self.fake_client.last_queries[0]["query"]["bool"]["filter"]
        self.assertIn({"terms": {"rule.groups": ["sysmon_replay"]}}, filters)

        # Sync #2: 300s overlap window re-fetches the 14 Phase 3.6A alerts (18:54Z)
        # while skipping the 3 Phase 2 alerts from 10 hours earlier (08:57Z), inserting 0!
        s2 = client.post("/api/v1/alerts/sync", headers=AUTH_HEADERS, json={})
        self.assertEqual(s2.status_code, 200)
        d2 = s2.json()
        self.assertEqual(d2["inserted_count"], 0)
        self.assertEqual(d2["fetched_count"], 14)
        self.assertEqual(d2["duplicate_count"], 14)
        self.assertEqual(d2["total_alerts_in_db"], 17)

        # Pagination check.
        p1 = client.get(
            "/api/v1/alerts?limit=5&offset=0", headers=AUTH_HEADERS
        ).json()
        p2 = client.get(
            "/api/v1/alerts?limit=5&offset=5", headers=AUTH_HEADERS
        ).json()
        self.assertEqual(p1["total"], 17)
        self.assertEqual(len(p1["items"]), 5)
        self.assertEqual(len(p2["items"]), 5)
        ids1 = {i["alert_identity"] for i in p1["items"]}
        ids2 = {i["alert_identity"] for i in p2["items"]}
        self.assertTrue(ids1.isdisjoint(ids2))

        # Filters: severity, rule_id, agent, mitre_id, event_timestamp vs indexed_timestamp.
        high = client.get("/api/v1/alerts?min_level=12", headers=AUTH_HEADERS).json()
        self.assertGreaterEqual(high["total"], 1)
        self.assertTrue(all(i["rule_level"] >= 12 for i in high["items"]))

        r100117 = client.get("/api/v1/alerts?rule_id=100117", headers=AUTH_HEADERS).json()
        self.assertEqual(r100117["total"], 1)
        self.assertEqual(r100117["items"][0]["source_computer"], "win-dc-262.attackrange.local")
        self.assertEqual(r100117["items"][0]["agent_name"], "GooningMachine")
        self.assertTrue(r100117["items"][0]["event_timestamp"].startswith("2021-02-03T"))
        self.assertTrue(r100117["items"][0]["indexed_timestamp"].startswith("2026-12-29T"))

        by_2021 = client.get(
            "/api/v1/alerts?event_from=2021-01-01T00:00:00Z", headers=AUTH_HEADERS
        ).json()
        self.assertTrue(all(i["event_timestamp"] >= "2021-01-01" for i in by_2021["items"]))

        by_mitre = client.get(
            "/api/v1/alerts?mitre_id=T1055", headers=AUTH_HEADERS
        ).json()
        self.assertEqual(by_mitre["total"], 2)

        by_agent = client.get(
            "/api/v1/alerts?agent_name=GooningMachine", headers=AUTH_HEADERS
        ).json()
        self.assertEqual(by_agent["total"], 17)

    def test_get_patch_alert_audit_history_and_error_handling(self) -> None:
        self.client.post("/api/v1/alerts/sync", headers=AUTH_HEADERS, json={})
        target_id = "wazuh-alerts-4.x-2026.12.29::cD4EwaIBpkEhI5yTyrbo"

        detail = self.client.get(f"/api/v1/alerts/{target_id}", headers=AUTH_HEADERS)
        self.assertEqual(detail.status_code, 200)
        raw_before = detail.json()["raw_alert"]
        self.assertEqual(detail.json()["status"], "new")

        # Update status twice -> check history & untouched raw_alert.
        u1 = self.client.patch(
            f"/api/v1/alerts/{target_id}",
            headers=AUTH_HEADERS,
            json={"status": "investigating", "analyst": "student1", "reason": "Reviewing LSASS dump"},
        )
        self.assertEqual(u1.status_code, 200)
        self.assertEqual(u1.json()["status"], "investigating")
        self.assertEqual(u1.json()["raw_alert"], raw_before)
        self.assertEqual(len(u1.json()["status_history"]), 1)
        self.assertEqual(u1.json()["status_history"][0]["previous_status"], "new")
        self.assertEqual(u1.json()["status_history"][0]["new_status"], "investigating")

        u2 = self.client.patch(
            f"/api/v1/alerts/{target_id}",
            headers=AUTH_HEADERS,
            json={"status": "closed", "analyst": "student1", "reason": "Confirmed lab test"},
        )
        self.assertEqual(u2.status_code, 200)
        self.assertEqual(len(u2.json()["status_history"]), 2)
        self.assertEqual(u2.json()["raw_alert"], raw_before)

        # Status filter works.
        closed = self.client.get("/api/v1/alerts?status=closed", headers=AUTH_HEADERS).json()
        self.assertEqual(closed["total"], 1)

        # Invalid IDs and malformed inputs return 404 / 422.
        self.assertEqual(
            self.client.get("/api/v1/alerts/nonexistent::id", headers=AUTH_HEADERS).status_code,
            404,
        )
        self.assertEqual(
            self.client.patch(
                "/api/v1/alerts/nonexistent::id",
                headers=AUTH_HEADERS,
                json={"status": "acknowledged"},
            ).status_code,
            404,
        )
        self.assertEqual(
            self.client.patch(
                f"/api/v1/alerts/{target_id}",
                headers=AUTH_HEADERS,
                json={"status": "invalid_status"},
            ).status_code,
            422,
        )
        self.assertEqual(
            self.client.get(
                "/api/v1/alerts?min_level=12&max_level=3", headers=AUTH_HEADERS
            ).status_code,
            422,
        )
        self.assertEqual(
            self.client.get(
                "/api/v1/alerts?event_from=not-a-timestamp", headers=AUTH_HEADERS
            ).status_code,
            422,
        )


if __name__ == "__main__":
    unittest.main()
