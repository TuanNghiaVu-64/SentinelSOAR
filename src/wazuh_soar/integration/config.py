"""Environment-based configuration for the Wazuh Indexer integration module.

Supports reading a local `.env` file using only the Python standard library
without overriding variables already set in the process environment.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional
from urllib.parse import urlparse

from .query import validate_alert_index_pattern

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_ENV_PATH = PROJECT_ROOT / ".env"


def _parse_env_file(env_path: Path) -> Dict[str, str]:
    values: Dict[str, str] = {}
    if not env_path.exists():
        return values
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        values[key] = value
    return values


def _get_env(key: str, file_vars: Dict[str, str], default: Optional[str] = None) -> Optional[str]:
    if key in os.environ:
        return os.environ[key]
    if key in file_vars:
        return file_vars[key]
    return default


@dataclass(frozen=True)
class IndexerConfig:
    """Validated runtime configuration (never contains hardcoded credentials)."""

    url: str
    username: str
    password: str
    ca_cert_path: Path
    alert_index: str = "wazuh-alerts-4.x-*"
    tls_server_name: Optional[str] = None
    allow_legacy_ca_key_usage: bool = False
    timeout_seconds: float = 15.0
    db_path: Path = PROJECT_ROOT / "data" / "soar.db"
    page_size: int = 100
    overlap_seconds: int = 300
    checkpoint_name: str = "default_alerts_poller"

    def __post_init__(self) -> None:
        parsed = urlparse(self.url)
        if parsed.scheme.lower() != "https":
            raise ValueError(
                f"WAZUH_INDEXER_URL must use https:// (got {self.url!r}); insecure HTTP is disallowed."
            )
        if not parsed.hostname:
            raise ValueError(f"WAZUH_INDEXER_URL is missing a hostname: {self.url!r}")
        if not self.username or not self.password:
            raise ValueError(
                "WAZUH_INDEXER_USERNAME and WAZUH_INDEXER_PASSWORD must be provided via environment."
            )
        if not self.ca_cert_path.exists():
            raise FileNotFoundError(
                f"WAZUH_INDEXER_CA_CERT file not found: {self.ca_cert_path}"
            )
        validate_alert_index_pattern(self.alert_index)
        if self.timeout_seconds <= 0:
            raise ValueError("WAZUH_INDEXER_TIMEOUT_SECONDS must be > 0")
        if self.page_size <= 0 or self.page_size > 10000:
            raise ValueError("SOAR_POLL_PAGE_SIZE must be between 1 and 10000")
        if self.overlap_seconds < 0:
            raise ValueError("SOAR_POLL_OVERLAP_SECONDS must be >= 0")

    def __repr__(self) -> str:
        # Never leak password in logs or tracebacks.
        return (
            f"IndexerConfig(url={self.url!r}, username={self.username!r}, "
            f"password='***', ca_cert_path={str(self.ca_cert_path)!r}, "
            f"alert_index={self.alert_index!r}, tls_server_name={self.tls_server_name!r})"
        )


def load_config(env_path: Optional[Path] = None) -> IndexerConfig:
    """Load and validate IndexerConfig from OS env vars and optional `.env` file."""
    target_env = env_path if env_path is not None else DEFAULT_ENV_PATH
    file_vars = _parse_env_file(target_env)

    url = _get_env("WAZUH_INDEXER_URL", file_vars, "https://127.0.0.1:9200") or ""
    username = _get_env("WAZUH_INDEXER_USERNAME", file_vars, "") or ""
    password = _get_env("WAZUH_INDEXER_PASSWORD", file_vars, "") or ""
    ca_raw = _get_env("WAZUH_INDEXER_CA_CERT", file_vars, "") or ""
    if not ca_raw:
        raise ValueError("WAZUH_INDEXER_CA_CERT must point to the Indexer root CA certificate.")

    tls_server_name = _get_env("WAZUH_INDEXER_TLS_SERVER_NAME", file_vars, None) or None
    allow_legacy_ca_raw = (
        _get_env("WAZUH_INDEXER_ALLOW_LEGACY_CA_KEY_USAGE", file_vars, "false") or "false"
    ).strip().lower()
    allow_legacy_ca_key_usage = allow_legacy_ca_raw in ("1", "true", "yes", "on")
    alert_index = _get_env("WAZUH_INDEXER_ALERT_INDEX", file_vars, "wazuh-alerts-4.x-*") or ""
    timeout_seconds = float(_get_env("WAZUH_INDEXER_TIMEOUT_SECONDS", file_vars, "15") or "15")
    db_raw = _get_env("SOAR_DB_PATH", file_vars, str(PROJECT_ROOT / "data" / "soar.db")) or ""
    page_size = int(_get_env("SOAR_POLL_PAGE_SIZE", file_vars, "100") or "100")
    overlap_seconds = int(_get_env("SOAR_POLL_OVERLAP_SECONDS", file_vars, "300") or "300")
    checkpoint_name = (
        _get_env("SOAR_POLL_CHECKPOINT_NAME", file_vars, "default_alerts_poller") or ""
    )

    return IndexerConfig(
        url=url,
        username=username,
        password=password,
        ca_cert_path=Path(ca_raw),
        alert_index=alert_index,
        tls_server_name=tls_server_name,
        allow_legacy_ca_key_usage=allow_legacy_ca_key_usage,
        timeout_seconds=timeout_seconds,
        db_path=Path(db_raw),
        page_size=page_size,
        overlap_seconds=overlap_seconds,
        checkpoint_name=checkpoint_name,
    )
