"""Unit and live integration tests for Phase 3 Wazuh Indexer integration."""

from __future__ import annotations

import datetime
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.integration import (
    AlertPoller,
    AlertQueryFilter,
    AlertStore,
    IndexerAuthError,
    IndexerConfig,
    IndexerTLSError,
    WazuhIndexerClient,
    build_alert_search_body,
    normalize_indexer_hit,
    validate_alert_index_pattern,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PHASE2_FIXTURE = PROJECT_ROOT / "docs" / "archive" / "evidence" / "phase2_indexer_alerts.json"
REAL_CA_CERT = Path(
    r"C:\Projects\wazuh-docker\single-node\config\wazuh_indexer_ssl_certs\root-ca.pem"
)


def _load_phase2_hits() -> List[Dict[str, Any]]:
    return json.loads(PHASE2_FIXTURE.read_text(encoding="utf-8-sig"))


def _write_dummy_self_signed_ca(path: Path) -> None:
    """Create an unrelated CA cert to prove invalid-CA TLS rejection."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "untrusted-test-ca")]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


class FakeIndexerClient:
    """In-memory Indexer simulator supporting range filtering and search_after."""

    def __init__(self, hits: List[Dict[str, Any]]) -> None:
        self.hits = list(hits)
        self.calls: List[Dict[str, Any]] = []

    def search_alerts_page(
        self,
        body: Dict[str, Any],
        *,
        index_pattern: Optional[str] = None,
    ) -> Dict[str, Any]:
        self.calls.append(body)
        if index_pattern:
            validate_alert_index_pattern(index_pattern)

        filtered = list(self.hits)
        query = body.get("query", {})
        for flt in query.get("bool", {}).get("filter", []):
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

        search_after = body.get("search_after")
        if search_after:
            sa_ts, sa_id = search_after[0], search_after[1]
            filtered = [h for h in filtered if sort_key(h) > (sa_ts, sa_id)]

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


class TestQueryGuardAndNormalization(unittest.TestCase):
    def test_index_pattern_guard_and_https_enforcement(self) -> None:
        self.assertEqual(
            validate_alert_index_pattern("wazuh-alerts-4.x-*"), "wazuh-alerts-4.x-*"
        )
        for bad in ("*", ".kibana*", ".opendistro_security", "wazuh-monitoring-*", "wazuh-alerts-4.x-*/../x"):
            with self.assertRaises(ValueError):
                validate_alert_index_pattern(bad)

        with tempfile.TemporaryDirectory() as tmp:
            ca = Path(tmp) / "ca.pem"
            ca.write_text("dummy", encoding="utf-8")
            with self.assertRaises(ValueError):
                IndexerConfig(
                    url="http://127.0.0.1:9200",
                    username="u",
                    password="p",
                    ca_cert_path=ca,
                )

    def test_query_builder_supports_all_filters(self) -> None:
        flt = AlertQueryFilter(
            rule_ids=["100115", "100122"],
            rule_groups=["sysmon_replay"],
            min_level=7,
            max_level=15,
            agent_name="GooningMachine",
            mitre_techniques=["T1003.001"],
            time_from="2026-12-29T00:00:00Z",
            time_to="2026-12-30T00:00:00Z",
        )
        body = build_alert_search_body(flt, page_size=2)
        self.assertEqual(body["size"], 2)
        self.assertEqual(body["sort"], [{"@timestamp": {"order": "asc"}}, {"_id": {"order": "asc"}}])
        filters = body["query"]["bool"]["filter"]
        self.assertEqual(len(filters), 6)

    def test_missing_optional_fields_remain_none(self) -> None:
        sparse_hit = {
            "_index": "wazuh-alerts-4.x-2026.12.29",
            "_id": "sparse-001",
            "_source": {
                "@timestamp": "2026-12-29T09:00:00.000Z",
                "rule": {"id": "100112", "level": 3},
            },
        }
        alert = normalize_indexer_hit(sparse_hit)
        self.assertEqual(alert.alert_identity, "wazuh-alerts-4.x-2026.12.29::sparse-001")
        self.assertEqual(alert.rule_id, "100112")
        self.assertEqual(alert.rule_level, 3)
        self.assertIsNone(alert.rule_description)
        self.assertIsNone(alert.agent_name)
        self.assertIsNone(alert.source_computer)
        self.assertIsNone(alert.event_timestamp)
        self.assertIsNone(alert.granted_access)
        self.assertEqual(alert.mitre_ids, [])
        self.assertEqual(alert.rule_groups, [])
        self.assertEqual(alert.raw_alert, sparse_hit["_source"])

    def test_phase2_fixture_distinguishes_agent_from_computer(self) -> None:
        hits = _load_phase2_hits()
        self.assertEqual(len(hits), 3)
        alerts = [normalize_indexer_hit(h) for h in hits]
        for alert in alerts:
            self.assertEqual(alert.agent_name, "GooningMachine")
            self.assertEqual(alert.source_computer, "win-dc-807.attackrange.local")
            self.assertTrue(alert.event_timestamp.startswith("2020-11-03T"))  # type: ignore[union-attr]
            self.assertTrue(alert.indexed_timestamp.startswith("2026-12-29T"))  # type: ignore[union-attr]


class TestStorageAndPolling(unittest.TestCase):
    def test_empty_results(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with AlertStore(Path(tmp) / "test.db") as store:
                poller = AlertPoller(FakeIndexerClient([]), store)
                res = poller.poll_once()
                self.assertEqual(res.fetched_count, 0)
                self.assertEqual(res.inserted_count, 0)
                self.assertEqual(res.duplicate_count, 0)
                self.assertEqual(store.count_alerts(), 0)

    def test_pagination_identical_timestamps_dedup_and_restart_recovery(self) -> None:
        hits = _load_phase2_hits()
        # Verify fixture really includes 2 alerts sharing the exact same millisecond.
        ts_list = [h["_source"]["@timestamp"] for h in hits]
        self.assertEqual(len(ts_list), 3)
        self.assertEqual(ts_list.count("2026-12-29T08:57:16.102Z"), 2)

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "soar.db"
            fake = FakeIndexerClient(hits)

            # First run with page_size=2 forces 2 pages over 3 alerts.
            with AlertStore(db_path) as store:
                poller = AlertPoller(fake, store, page_size=2, overlap_seconds=300)
                r1 = poller.poll_once()
                self.assertEqual(r1.pages_fetched, 2)
                self.assertEqual(r1.fetched_count, 3)
                self.assertEqual(r1.inserted_count, 3)
                self.assertEqual(r1.duplicate_count, 0)
                self.assertEqual(r1.new_checkpoint_ts, "2026-12-29T08:57:16.116Z")
                self.assertEqual(store.count_alerts(), 3)
                first_seen_before = {
                    a["alert_identity"]: a["first_seen_at"] for a in store.list_alerts()
                }

            # Simulate full restart: brand-new AlertStore and AlertPoller on same DB.
            with AlertStore(db_path) as store2:
                poller2 = AlertPoller(fake, store2, page_size=2, overlap_seconds=300)
                r2 = poller2.poll_once()
                self.assertEqual(r2.previous_checkpoint_ts, "2026-12-29T08:57:16.116Z")
                self.assertEqual(r2.fetched_count, 3)
                self.assertEqual(r2.inserted_count, 0)
                self.assertEqual(r2.duplicate_count, 3)
                self.assertEqual(store2.count_alerts(), 3)
                first_seen_after = {
                    a["alert_identity"]: a["first_seen_at"] for a in store2.list_alerts()
                }
                self.assertEqual(first_seen_before, first_seen_after)

    def test_late_arriving_alert_caught_by_overlap_window(self) -> None:
        hits = _load_phase2_hits()
        late_hit = {
            "_index": "wazuh-alerts-4.x-2026.12.29",
            "_id": "late-arrival-999",
            "_source": {
                "@timestamp": "2026-12-29T08:55:00.000Z",  # 2+ min before checkpoint
                "timestamp": "2026-12-29T08:55:00.000+0000",
                "rule": {"id": "100114", "level": 7, "description": "Late dual-use alert"},
                "agent": {"id": "001", "name": "GooningMachine"},
                "data": {"win": {"system": {"computer": "win-dc-262.attackrange.local", "eventID": "10"}}},
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "late.db"
            fake = FakeIndexerClient(hits)
            with AlertStore(db_path) as store:
                poller = AlertPoller(fake, store, page_size=10, overlap_seconds=300)
                r1 = poller.poll_once()
                self.assertEqual(r1.inserted_count, 3)

                # Late alert is indexed AFTER poll 1 with an earlier @timestamp.
                fake.hits.append(late_hit)
                r2 = poller.poll_once()
                self.assertEqual(r2.inserted_count, 1)
                self.assertEqual(r2.duplicate_count, 3)
                self.assertEqual(store.count_alerts(), 4)
                # Checkpoint must NOT regress to the late alert's earlier timestamp.
                self.assertEqual(r2.new_checkpoint_ts, "2026-12-29T08:57:16.116Z")
                self.assertIsNotNone(
                    store.get_alert("wazuh-alerts-4.x-2026.12.29::late-arrival-999")
                )


class TestLiveWazuhIndexer(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.user = os.getenv("WAZUH_INDEXER_USERNAME", "")
        cls.password = os.getenv("WAZUH_INDEXER_PASSWORD", "")
        cls.url = os.getenv("WAZUH_INDEXER_URL", "https://127.0.0.1:9200")
        cls.tls_server_name = os.getenv("WAZUH_INDEXER_TLS_SERVER_NAME", "wazuh.indexer")

    def _require_live_creds(self) -> None:
        if not (self.user and self.password and REAL_CA_CERT.exists()):
            self.skipTest("Live Indexer credentials or root-ca.pem not configured in env")

    def test_live_tls_connection_and_health_check(self) -> None:
        self._require_live_creds()
        cfg = IndexerConfig(
            url=self.url,
            username=self.user,
            password=self.password,
            ca_cert_path=REAL_CA_CERT,
            tls_server_name=self.tls_server_name,
            allow_legacy_ca_key_usage=True,
        )
        info = WazuhIndexerClient(cfg).health_check()
        self.assertIn("cluster_name", info)
        self.assertIn("version", info)

    def test_live_invalid_credentials_rejected(self) -> None:
        self._require_live_creds()
        cfg = IndexerConfig(
            url=self.url,
            username="invalid-user",
            password="wrong-password",
            ca_cert_path=REAL_CA_CERT,
            tls_server_name=self.tls_server_name,
            allow_legacy_ca_key_usage=True,
        )
        with self.assertRaises(IndexerAuthError):
            WazuhIndexerClient(cfg).health_check()

    def test_live_invalid_ca_cert_rejected(self) -> None:
        self._require_live_creds()
        with tempfile.TemporaryDirectory() as tmp:
            bad_ca = Path(tmp) / "untrusted_ca.pem"
            _write_dummy_self_signed_ca(bad_ca)
            cfg = IndexerConfig(
                url=self.url,
                username=self.user,
                password=self.password,
                ca_cert_path=bad_ca,
                tls_server_name=self.tls_server_name,
                allow_legacy_ca_key_usage=True,
            )
            with self.assertRaises(IndexerTLSError):
                WazuhIndexerClient(cfg).health_check()


if __name__ == "__main__":
    unittest.main()
