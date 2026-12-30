"""Live integration check for Phase 5D Investigation Workspace API contracts.

Runs ALL mutating checks strictly on an isolated temporary COPY of `data/soar.db`.
Confirms real `data/soar.db` remains 100% untouched.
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

    with tempfile.TemporaryDirectory() as tmp:
        tmp_db = Path(tmp) / "soar_5d_temp.db"
        shutil.copy2(REAL_DB, tmp_db)
        server, thread, base_url = _run_server(tmp_db, key)
        try:
            with httpx.Client(base_url=base_url, timeout=10.0) as client:
                alerts = client.get("/api/v1/alerts?limit=2", headers=headers).json()["items"]
                aid = alerts[0]["alert_identity"]
                inc = client.post(
                    "/api/v1/incidents",
                    headers=headers,
                    json={
                        "title": "Phase 5D temp investigation",
                        "severity": "high",
                        "priority": "p2",
                        "created_by": "analyst1",
                        "alert_ids": [aid],
                    },
                ).json()
                inc_id = inc["incident_id"]

                # Alert status transition -> should appear in timeline
                client.patch(
                    f"/api/v1/alerts/{aid}",
                    headers=headers,
                    json={"status": "investigating", "analyst": "analyst2", "reason": "Triage"},
                )

                note = client.post(
                    f"/api/v1/incidents/{inc_id}/notes",
                    headers=headers,
                    json={"author": "analyst1", "content": "Initial note"},
                ).json()
                note_v2 = client.patch(
                    f"/api/v1/incidents/{inc_id}/notes/{note['note_id']}",
                    headers=headers,
                    json={"editor": "analyst2", "content": "Revised note"},
                ).json()
                note_del = client.delete(
                    f"/api/v1/incidents/{inc_id}/notes/{note['note_id']}?deleted_by=lead1",
                    headers=headers,
                ).json()

                finding = client.post(
                    f"/api/v1/incidents/{inc_id}/findings",
                    headers=headers,
                    json={
                        "analyst": "analyst1",
                        "finding_type": "hypothesis",
                        "title": "Suspicious LSASS access",
                        "description": "Under review.",
                        "confidence": "medium",
                    },
                ).json()
                finding_upd = client.patch(
                    f"/api/v1/incidents/{inc_id}/findings/{finding['finding_id']}",
                    headers=headers,
                    json={"updated_by": "lead1", "confidence": "high"},
                ).json()

                timeline = client.get(f"/api/v1/incidents/{inc_id}/timeline", headers=headers).json()
                evidence = client.get(f"/api/v1/incidents/{inc_id}/evidence", headers=headers).json()
                audit = client.get(f"/api/v1/incidents/{inc_id}/audit", headers=headers).json()
        finally:
            server.should_exit = True
            thread.join(timeout=5)

    hash_after = _sha256(REAL_DB)
    print(
        json.dumps(
            {
                "real_db_unchanged": hash_before == hash_after,
                "temp_db_checks": {
                    "note_revisions_after_edit": len(note_v2["history"]),
                    "note_soft_deleted": note_del["is_deleted"],
                    "note_revisions_after_delete": len(note_del["history"]),
                    "finding_updated_confidence": finding_upd["confidence"],
                    "timeline_total": timeline["total"],
                    "timeline_event_types": sorted({e["event_type"] for e in timeline["items"]}),
                    "evidence_total": evidence["total"],
                    "evidence_has_raw_alert": isinstance(evidence["items"][0]["raw_alert"], dict),
                    "audit_total": audit["total"],
                },
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
