"""Live integration check for Phase 5C Incident Management & Correlation APIs.

- Read-only checks against REAL `data/soar.db` (`GET /api/v1/incidents` and
  `POST /api/v1/incidents/correlations/suggest`). Zero writes to live DB.
- Full create -> update -> link -> unlink checks strictly on an isolated
  temporary COPY of `data/soar.db`.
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
            inc_list = client.get("/api/v1/incidents?limit=25&offset=0", headers=headers)
            corr = client.post(
                "/api/v1/incidents/correlations/suggest",
                headers=headers,
                json={"time_window_seconds": 60, "min_score": 4, "include_low_severity": False},
            )
            inc_after = client.get("/api/v1/incidents?limit=25&offset=0", headers=headers)
            corr_body = corr.json()
    finally:
        server.should_exit = True
        thread.join(timeout=5)

    # 2. Mutating workflow strictly on an isolated temporary COPY
    with tempfile.TemporaryDirectory() as tmp:
        tmp_db = Path(tmp) / "soar_5c_temp.db"
        shutil.copy2(REAL_DB, tmp_db)
        server2, thread2, base_url2 = _run_server(tmp_db, key)
        try:
            with httpx.Client(base_url=base_url2, timeout=10.0) as client:
                s0 = corr_body["suggestions"][0]
                created = client.post(
                    "/api/v1/incidents",
                    headers=headers,
                    json={
                        "title": s0["suggested_title"],
                        "severity": "high",
                        "priority": "p2",
                        "classification": "unclassified",
                        "created_by": "phase5c-temp-test",
                        "alert_ids": [],
                    },
                )
                inc_id = created.json()["incident_id"]
                linked = client.post(
                    f"/api/v1/incidents/{inc_id}/alerts",
                    headers=headers,
                    json={
                        "alert_ids": s0["alert_ids"],
                        "added_by": "phase5c-temp-test",
                        "reason": "Correlation review",
                        "correlation_rule": s0["suggestion_id"],
                    },
                )
                updated = client.patch(
                    f"/api/v1/incidents/{inc_id}",
                    headers=headers,
                    json={"status": "investigating", "updated_by": "phase5c-temp-test"},
                )
                unlinked = client.delete(
                    f"/api/v1/incidents/{inc_id}/alerts/{s0['alert_ids'][0]}?removed_by=phase5c-temp-test",
                    headers=headers,
                )
        finally:
            server2.should_exit = True
            thread2.join(timeout=5)

    hash_after = _sha256(REAL_DB)
    print(
        json.dumps(
            {
                "real_db_read_only": {
                    "list_status": inc_list.status_code,
                    "list_total_before": inc_list.json()["total"],
                    "list_total_after_corr": inc_after.json()["total"],
                    "corr_status": corr.status_code,
                    "alerts_evaluated": corr_body["alerts_evaluated"],
                    "suggestions_count": corr_body["suggestions_count"],
                    "suggestion_ids": [s["suggestion_id"] for s in corr_body["suggestions"]],
                    "real_db_unchanged": hash_before == hash_after,
                },
                "temp_db_workflow": {
                    "create_status": created.status_code,
                    "link_status": linked.status_code,
                    "linked_added_count": linked.json()["added_count"],
                    "update_status": updated.status_code,
                    "updated_incident_status": updated.json()["status"],
                    "unlink_status": unlinked.status_code,
                    "alert_preserved": unlinked.json()["alert_preserved"],
                },
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
