"""Environment-based configuration for the Wazuh-Based SOAR FastAPI backend.

Reads OS environment variables and an optional local `.env` file without
overriding variables already set in the process environment. Never hardcodes
secrets, API keys, or Wazuh credentials.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from wazuh_soar.integration.config import _parse_env_file

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_ENV_PATH = PROJECT_ROOT / ".env"


def _get_env(
    key: str,
    file_vars: Dict[str, str],
    default: Optional[str] = None,
) -> Optional[str]:
    if key in os.environ:
        return os.environ[key]
    if key in file_vars:
        return file_vars[key]
    return default


def _parse_csv(raw: Optional[str], default: List[str]) -> List[str]:
    if raw is None or not raw.strip():
        return list(default)
    return [item.strip() for item in raw.split(",") if item.strip()]


@dataclass(frozen=True)
class APIConfig:
    """Validated runtime configuration for the SOAR backend server."""

    host: str = "127.0.0.1"
    port: int = 8000
    db_path: Path = PROJECT_ROOT / "data" / "soar.db"
    api_key: Optional[str] = None
    cors_origins: List[str] = field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"]
    )
    default_sync_rule_groups: List[str] = field(
        default_factory=lambda: ["sysmon_replay"]
    )
    ingest_jsonl_path: Path = PROJECT_ROOT / "ingest" / "sysmon_replay.jsonl"
    dataset_root: Optional[Path] = None
    env_path: Optional[Path] = DEFAULT_ENV_PATH

    def __post_init__(self) -> None:
        if self.port <= 0 or self.port > 65535:
            raise ValueError(f"SOAR_PORT must be between 1 and 65535 (got {self.port})")
        if not self.host.strip():
            raise ValueError("SOAR_HOST must be a non-empty bind address")
        for origin in self.cors_origins:
            if origin == "*":
                raise ValueError(
                    "Wildcard CORS origin '*' is disallowed; specify explicit origins."
                )

    def __repr__(self) -> str:
        masked = "***" if self.api_key else None
        return (
            f"APIConfig(host={self.host!r}, port={self.port}, "
            f"db_path={str(self.db_path)!r}, api_key={masked!r}, "
            f"cors_origins={self.cors_origins!r}, "
            f"default_sync_rule_groups={self.default_sync_rule_groups!r})"
        )


def load_api_config(env_path: Optional[Path] = None) -> APIConfig:
    """Load APIConfig from OS environment variables and optional `.env` file."""
    target_env = env_path if env_path is not None else DEFAULT_ENV_PATH
    file_vars = _parse_env_file(target_env)

    host = (_get_env("SOAR_HOST", file_vars, "127.0.0.1") or "127.0.0.1").strip()
    port = int(_get_env("SOAR_PORT", file_vars, "8000") or "8000")
    db_raw = _get_env("SOAR_DB_PATH", file_vars, str(PROJECT_ROOT / "data" / "soar.db")) or ""
    api_key_raw = _get_env("SOAR_API_KEY", file_vars, None)
    api_key = api_key_raw.strip() if api_key_raw and api_key_raw.strip() else None

    cors_origins = _parse_csv(
        _get_env("SOAR_CORS_ORIGINS", file_vars, None),
        ["http://localhost:5173", "http://127.0.0.1:5173"],
    )
    default_sync_rule_groups = _parse_csv(
        _get_env("SOAR_SYNC_RULE_GROUPS", file_vars, None),
        ["sysmon_replay"],
    )
    ingest_raw = _get_env(
        "SOAR_INGEST_JSONL_PATH",
        file_vars,
        str(PROJECT_ROOT / "ingest" / "sysmon_replay.jsonl"),
    ) or str(PROJECT_ROOT / "ingest" / "sysmon_replay.jsonl")
    dataset_root_raw = _get_env("SOAR_DATASET_ROOT", file_vars, None)
    dataset_root = (
        Path(dataset_root_raw.strip())
        if dataset_root_raw and dataset_root_raw.strip()
        else None
    )

    return APIConfig(
        host=host,
        port=port,
        db_path=Path(db_raw),
        api_key=api_key,
        cors_origins=cors_origins,
        default_sync_rule_groups=default_sync_rule_groups,
        ingest_jsonl_path=Path(ingest_raw),
        dataset_root=dataset_root,
        env_path=target_env,
    )
