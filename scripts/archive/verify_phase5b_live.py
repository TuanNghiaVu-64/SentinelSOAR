"""Live integration check for Phase 5B Alert Management API contracts.

- Performs READ-ONLY queries (`GET /api/v1/alerts`, pagination, filtering,
  `GET /api/v1/alerts/{alert_id}`) against the real `data/soar.db` without
  modifying ANY live alert status or row.
- Tests `PATCH /api/v1/alerts/{alert_id}` strictly on an isolated temporary
  COPY of `data/soar.db` so real records remain completely untouched.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import shutil
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

import httpx
import uvicorn

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.api.app import create_app
from wazuh_soar.api.config import APIConfig

REAL_DB = PROJECT_ROOT / "data" / "soar.db"
VITE_ORIGIN = "http://127.0.0.1:5173"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _run_server(db_path: Path, api_key: str) -> tuple[uvicorn.Server, threading.Thread, str]:
    port = _free_port()
    cfg = APIConfig(
        host="127.0.0.1",
        port=port,
        db_path=db_path,
        api_key=api_key,
        cors_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        env_path=PROJECT_ROOT / ".env",
    )
    app = create_app(cfg)
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(50):
        if server.started:
            break
        time.sleep(0.05)
    return server, thread, f"http://127.0.0.1:{port}"


def main() -> None:
    hash_before = _sha256(REAL_DB)
    key = secrets.token_urlsafe(24)
    headers = {"Origin": VITE_ORIGIN, "X-API-Key": key}

    # 1. Read-only checks against REAL data/soar.db
    server, thread, base_url = _run_server(REAL_DB, key)
    try:
        with httpx.Client(base_url=base_url, timeout=10.0) as client:
            p1 = client.get("/api/v1/alerts?limit=5&offset=0", headers=headers)
            p2 = client.get("/api/v1/alerts?limit=5&offset=5", headers=headers)
            filtered = client.get(
                "/api/v1/alerts?min_level=12&mitre_id=T1003.001&agent_name=GooningMachine",
                headers=headers,
            )
            empty = client.get("/api/v1/alerts?rule_id=999999", headers=headers)
            bad_range = client.get("/api/v1/alerts?min_level=12&max_level=3", headers=headers)

            sample_id = p1.json()["items"][0]["alert_identity"]
            detail = client.get(f"/api/v1/alerts/{sample_id}", headers=headers)
            missing = client.get("/api/v1/alerts/wazuh::DOES_NOT_EXIST", headers=headers)
            detail_json = detail.json()
    finally:
        server.should_exit = True
        thread.join(timeout=5)

    # 2. Write check (PATCH) strictly on an isolated temporary copy
    with tempfile.TemporaryDirectory() as tmp:
        tmp_db = Path(tmp) / "soar_5b_patch_test.db"
        shutil.copy2(REAL_DB, tmp_db)
        server2, thread2, base_url2 = _run_server(tmp_db, key)
        try:
            with httpx.Client(base_url=base_url2, timeout=10.0) as client:
                before_raw = client.get(f"/api/v1/alerts/{sample_id}", headers=headers).json()["raw_alert"]
                patched = client.patch(
                    f"/api/v1/alerts/{sample_id}",
                    headers=headers,
                    json={
                        "status": "investigating",
                        "analyst": "phase5b-live-test",
                        "reason": "Isolated temp-DB PATCH verification",
                    },
                )
                patch_body = patched.json()
        finally:
            server2.should_exit = True
            thread2.join(timeout=5)

    hash_after = _sha256(REAL_DB)
    report = {
        "real_db_read_only_checks": {
            "page1_status": p1.status_code,
            "page1_total": p1.json()["total"],
            "page1_count": len(p1.json()["items"]),
            "page2_count": len(p2.json()["items"]),
            "distinct_pages": p1.json()["items"][0]["alert_identity"] != p2.json()["items"][0]["alert_identity"],
            "filtered_total": filtered.json()["total"],
            "empty_total": empty.json()["total"],
            "invalid_range_status": bad_range.status_code,
            "detail_status": detail.status_code,
            "detail_sample_host_vs_agent": {
                "source_computer": detail_json["source_computer"],
                "agent_name": detail_json["agent_name"],
            },
            "detail_sample_timestamps": {
                "event_timestamp": detail_json["event_timestamp"],
                "indexed_timestamp": detail_json["indexed_timestamp"],
            },
            "missing_alert_status": missing.status_code,
            "real_db_unchanged": hash_before == hash_after,
        },
        "temp_db_patch_check": {
            "patch_status": patched.status_code,
            "new_status": patch_body["status"],
            "history_count": len(patch_body["status_history"]),
            "raw_alert_unchanged": patch_body["raw_alert"] == before_raw,
        },
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
