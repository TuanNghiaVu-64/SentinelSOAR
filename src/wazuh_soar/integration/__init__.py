"""Phase 3: Secure Wazuh Indexer integration, normalization, dedup, and polling."""

from .config import IndexerConfig, load_config
from .deduplication import build_alert_identity
from .indexer_client import WazuhIndexerClient
from .models import (
    AlertQueryFilter,
    IndexerAPIError,
    IndexerAuthError,
    IndexerConnectionError,
    IndexerError,
    IndexerTimeoutError,
    IndexerTLSError,
    NormalizedAlert,
    PollCheckpoint,
    PollResult,
)
from .normalizer import normalize_indexer_hit
from .poller import AlertPoller
from .query import build_alert_search_body, validate_alert_index_pattern
from .storage import AlertStore

__all__ = [
    "AlertPoller",
    "AlertQueryFilter",
    "AlertStore",
    "IndexerAPIError",
    "IndexerAuthError",
    "IndexerConfig",
    "IndexerConnectionError",
    "IndexerError",
    "IndexerTLSError",
    "IndexerTimeoutError",
    "NormalizedAlert",
    "PollCheckpoint",
    "PollResult",
    "WazuhIndexerClient",
    "build_alert_identity",
    "build_alert_search_body",
    "load_config",
    "normalize_indexer_hit",
    "validate_alert_index_pattern",
]
