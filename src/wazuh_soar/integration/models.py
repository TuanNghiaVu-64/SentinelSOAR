"""Typed models and exception hierarchy for Wazuh Indexer integration."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, List, Optional


class IndexerError(Exception):
    """Base error for all Wazuh Indexer client failures."""


class IndexerConnectionError(IndexerError):
    """Raised when TCP/network connection to the Indexer fails."""


class IndexerTLSError(IndexerError):
    """Raised when TLS certificate, CA trust, or hostname verification fails."""


class IndexerTimeoutError(IndexerError):
    """Raised when an Indexer HTTP request exceeds the configured timeout."""


class IndexerAuthError(IndexerError):
    """Raised on HTTP 401/403 authentication or authorization failures."""


class IndexerAPIError(IndexerError):
    """Raised on unexpected HTTP status codes or malformed JSON responses."""

    def __init__(self, message: str, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class AlertQueryFilter:
    """Filter criteria for retrieving documents from `wazuh-alerts-4.x-*`."""

    rule_ids: Optional[List[str]] = None
    rule_groups: Optional[List[str]] = None
    min_level: Optional[int] = None
    max_level: Optional[int] = None
    agent_name: Optional[str] = None
    mitre_techniques: Optional[List[str]] = None
    time_from: Optional[str] = None
    time_to: Optional[str] = None


@dataclass(frozen=True)
class NormalizedAlert:
    """Canonical internal representation of a single Wazuh alert document.

    Missing source fields remain `None` (JSON `null`) — values are never invented.
    `agent_*` identifies the collecting Wazuh agent, while `source_computer`
    identifies the original Windows host recorded inside the Sysmon event.
    """

    alert_identity: str
    index_name: str
    doc_id: str
    rule_id: Optional[str] = None
    rule_description: Optional[str] = None
    rule_level: Optional[int] = None
    rule_groups: List[str] = field(default_factory=list)
    mitre_ids: List[str] = field(default_factory=list)
    mitre_tactics: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    agent_id: Optional[str] = None
    agent_name: Optional[str] = None
    agent_ip: Optional[str] = None
    event_timestamp: Optional[str] = None
    ingestion_timestamp: Optional[str] = None
    indexed_timestamp: Optional[str] = None
    source_computer: Optional[str] = None
    event_id: Optional[str] = None
    event_record_id: Optional[str] = None
    channel: Optional[str] = None
    provider_name: Optional[str] = None
    source_image: Optional[str] = None
    target_image: Optional[str] = None
    granted_access: Optional[str] = None
    decoder_name: Optional[str] = None
    run_id: Optional[str] = None
    source_mode: Optional[str] = None
    source_ref_id: Optional[str] = None
    event_fingerprint: Optional[str] = None
    raw_alert: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PollCheckpoint:
    """Persistent cursor for incremental polling recovery."""

    checkpoint_name: str
    last_timestamp: Optional[str] = None
    last_doc_id: Optional[str] = None
    last_index_name: Optional[str] = None
    overlap_seconds: int = 300
    total_polls: int = 0
    last_poll_at: Optional[str] = None


@dataclass
class PollResult:
    """Metrics produced by a single `poll_once()` execution."""

    checkpoint_name: str
    window_start: Optional[str]
    window_end: Optional[str]
    pages_fetched: int = 0
    fetched_count: int = 0
    inserted_count: int = 0
    duplicate_count: int = 0
    previous_checkpoint_ts: Optional[str] = None
    new_checkpoint_ts: Optional[str] = None
