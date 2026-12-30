"""Stable alert identity helpers for duplicate detection and prevention."""

from __future__ import annotations

from typing import Any, Dict, Tuple


def extract_hit_identity(hit: Dict[str, Any]) -> Tuple[str, str, str]:
    """Return `(alert_identity, index_name, doc_id)` from an Indexer hit.

    Using `_index` together with `_id` provides a stable identity guaranteed
    unique across daily Wazuh alert indices (`wazuh-alerts-4.x-YYYY.MM.DD`).
    Raises ValueError if either component is missing so malformed hits cannot
    collide silently.
    """
    index_name = hit.get("_index")
    doc_id = hit.get("_id")
    if not isinstance(index_name, str) or not index_name.strip():
        raise ValueError("Indexer hit is missing required '_index' string")
    if not isinstance(doc_id, str) or not doc_id.strip():
        raise ValueError("Indexer hit is missing required '_id' string")
    return build_alert_identity(index_name, doc_id), index_name, doc_id


def build_alert_identity(index_name: str, doc_id: str) -> str:
    """Build canonical identity key combining index name and document ID."""
    if not index_name or not doc_id:
        raise ValueError("Both index_name and doc_id must be non-empty strings")
    return f"{index_name}::{doc_id}"
