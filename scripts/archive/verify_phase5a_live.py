"""Read-only live integration check between the Phase 5A frontend contract and FastAPI.

Starts the real Uvicorn backend (`wazuh_soar.api.app.create_app`) on 127.0.0.1
using an ephemeral port + ephemeral SOAR_API_KEY (never saved or printed),
checks CORS headers for Vite's exact origin, validates GET /api/v1/health and
X-API-Key auth behavior (401 / 200), confirms zero database mutations, and
stops cleanly.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import socket
import sys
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

DB_PATH = PROJECT_ROOT / "data" / "soar.db"
VITE_ORIGIN = "http://127.0.0.1:5173"


def _db_sha256() -> str:
    return hashlib.sha256(DB_PATH.read_bytes()).hexdigest()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def main() -> None:
    hash_before = _db_sha256()
    port = _free_port()
    ephemeral_key = secrets.token_urlsafe(24)

    cfg = APIConfig(
        host="127.0.0.1",
        port=port,
        db_path=DB_PATH,
        api_key=ephemeral_key,
        cors_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        env_path=PROJECT_ROOT / ".env",
    )
    app = create_app(cfg)
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    try:
        # Wait for server startup
        for _ in range(50):
            if server.started:
                break
            time.sleep(0.05)

        with httpx.Client(base_url=base_url, timeout=10.0) as client:
            health_res = client.get("/api/v1/health", headers={"Origin": VITE_ORIGIN})
            preflight_res = client.options(
                "/api/v1/response/actions",
                headers={
                    "Origin": VITE_ORIGIN,
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Headers": "X-API-Key",
                },
            )
            no_key_res = client.get(
                "/api/v1/response/actions", headers={"Origin": VITE_ORIGIN}
            )
            bad_key_res = client.get(
                "/api/v1/response/actions",
                headers={"Origin": VITE_ORIGIN, "X-API-Key": "invalid-test-key"},
            )
            ok_key_res = client.get(
                "/api/v1/response/actions",
                headers={"Origin": VITE_ORIGIN, "X-API-Key": ephemeral_key},
            )
    finally:
        server.should_exit = True
        thread.join(timeout=5)

    hash_after = _db_sha256()
    report = {
        "health_check": {
            "http_status": health_res.status_code,
            "cors_allow_origin": health_res.headers.get("access-control-allow-origin"),
            "body": health_res.json(),
        },
        "cors_preflight_x_api_key": {
            "http_status": preflight_res.status_code,
            "cors_allow_origin": preflight_res.headers.get("access-control-allow-origin"),
            "cors_allow_headers": preflight_res.headers.get("access-control-allow-headers"),
        },
        "auth_probe": {
            "missing_key_status": no_key_res.status_code,
            "invalid_key_status": bad_key_res.status_code,
            "valid_key_status": ok_key_res.status_code,
        },
        "database_unchanged": hash_before == hash_after,
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
