"""Configuration paths and defaults for Phase 1 ingestion and replay.

All paths can be overridden via environment variables so no environment-specific
settings are hardcoded into business logic. The original attack dataset is
strictly treated as read-only input.
"""

from __future__ import annotations

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]

DEFAULT_DATASET_PATH = Path(
    os.getenv(
        "SOAR_DATASET_PATH",
        r"C:\Projects\attack_data\datasets\attack_techniques\T1003.001\atomic_red_team\windows-sysmon.log",
    )
)

DEFAULT_STAGING_DIR = Path(
    os.getenv("SOAR_STAGING_DIR", str(PROJECT_ROOT / "staging"))
)

DEFAULT_STAGING_DATASET_COPY = DEFAULT_STAGING_DIR / "windows-sysmon.staging.log"
DEFAULT_REPLAY_OUTPUT = DEFAULT_STAGING_DIR / "replay_events.jsonl"
DEFAULT_REPLAY_STATE = DEFAULT_STAGING_DIR / "replay_state.json"
DEFAULT_REPLAY_ERRORS = DEFAULT_STAGING_DIR / "replay_errors.log"
