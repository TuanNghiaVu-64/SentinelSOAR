"""Run the Phase 4A FastAPI backend via Uvicorn (bound to 127.0.0.1 by default)."""

from __future__ import annotations

import uvicorn

from .app import create_app
from .config import load_api_config


def main() -> None:
    cfg = load_api_config()
    app = create_app(cfg)
    uvicorn.run(app, host=cfg.host, port=cfg.port, log_level="info")


if __name__ == "__main__":
    main()
