"""Live verification of Phase 4A FastAPI backend against real soar.db and Wazuh Indexer."""

from __future__ import annotations

import json
import os
import secrets
import sys
from pathlib import Path

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.api.app import create_app
from wazuh_soar.api.config import APIConfig


def main() -> int:
    # Ephemeral runtime key solely for this verification run (never saved or logged).
    api_key = secrets.token_urlsafe(24)
    headers = {"X-API-Key": api_key}

    cfg = APIConfig(
        host="127.0.0.1",
        port=8000,
        db_path=PROJECT_ROOT / "data" / "soar.db",
        api_key=api_key,
        cors_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        default_sync_rule_groups=["sysmon_replay"],
    )
    app = create_app(cfg)
    client = TestClient(app)

    print("=== 1. GET /api/v1/health ===")
    h = client.get("/api/v1/health")
    print("HTTP", h.status_code, json.dumps(h.json(), indent=2))
    assert h.status_code == 200
    assert h.json()["database"]["status"] == "ok"
    assert h.json()["indexer"]["status"] == "ok"
    assert h.json()["database"]["alerts_count"] == 3

    print("\n=== 2. POST /api/v1/alerts/sync (Sync #1: should fetch 17, insert 14, dup 3) ===")
    s1 = client.post("/api/v1/alerts/sync", headers=headers, json={})
    print("HTTP", s1.status_code, json.dumps(s1.json(), indent=2))
    assert s1.status_code == 200
    d1 = s1.json()
    assert d1["inserted_count"] == 14
    assert d1["duplicate_count"] == 3
    assert d1["total_alerts_in_db"] == 17

    print("\n=== 3. POST /api/v1/alerts/sync (Sync #2: repeat must insert 0!) ===")
    s2 = client.post("/api/v1/alerts/sync", headers=headers, json={})
    print("HTTP", s2.status_code, json.dumps(s2.json(), indent=2))
    assert s2.status_code == 200
    d2 = s2.json()
    assert d2["inserted_count"] == 0
    assert d2["total_alerts_in_db"] == 17

    print("\n=== 4. GET /api/v1/alerts?limit=5&offset=0 ===")
    lst = client.get("/api/v1/alerts?limit=5&offset=0", headers=headers)
    assert lst.status_code == 200
    body = lst.json()
    print(f"HTTP {lst.status_code} total={body['total']} returned={len(body['items'])}")
    assert body["total"] == 17
    for item in body["items"]:
        print(
            f"  rule={item['rule_id']} lvl={item['rule_level']:2d} "
            f"agent={item['agent_name']} comp={item['source_computer']} "
            f"event_ts={item['event_timestamp']} indexed_ts={item['indexed_timestamp']} "
            f"status={item['status']}"
        )

    print("\n=== 5. GET /api/v1/alerts/{alert_id} (Rule 100117 TaskMgr dump) ===")
    r117 = client.get("/api/v1/alerts?rule_id=100117", headers=headers).json()
    assert r117["total"] == 1
    aid = r117["items"][0]["alert_identity"]
    det = client.get(f"/api/v1/alerts/{aid}", headers=headers)
    assert det.status_code == 200
    djson = det.json()
    print(
        f"HTTP {det.status_code} id={aid} rule={djson['rule_id']} lvl={djson['rule_level']} "
        f"mitre={djson['mitre_ids']} has_raw_alert={bool(djson['raw_alert'])} "
        f"history_len={len(djson['status_history'])}"
    )

    print("\n=== 6. Security check: no auth -> 401 ===")
    unauth = client.get("/api/v1/alerts")
    print("HTTP", unauth.status_code, unauth.json())
    assert unauth.status_code == 401

    # Sanity check: ensure no secrets appear in any response body.
    idx_pw = os.environ.get("WAZUH_INDEXER_PASSWORD", "")
    if idx_pw:
        assert idx_pw not in h.text and idx_pw not in det.text
    assert api_key not in h.text and api_key not in det.text

    print("\nLIVE_PHASE_4A_VERIFICATION: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
