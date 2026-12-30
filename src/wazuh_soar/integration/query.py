"""Alert query builder, index-pattern guard, and search_after pagination."""

from __future__ import annotations

import re
from typing import Any, Dict, Iterator, List, Optional, Tuple

from .models import AlertQueryFilter

_ALLOWED_INDEX_RE = re.compile(r"^wazuh-alerts-4\.x-[a-zA-Z0-9.*_-]+$")


def validate_alert_index_pattern(index_pattern: str) -> str:
    """Restrict queries strictly to `wazuh-alerts-4.x-*` alert indices.

    Rejects wildcards like `*`, dot-prefixed internal indices (`.kibana`,
    `.opendistro_security`), monitoring/statistics indices, and path segments.
    """
    if (
        not index_pattern
        or ".." in index_pattern
        or "/" in index_pattern
        or not _ALLOWED_INDEX_RE.match(index_pattern)
    ):
        raise ValueError(
            f"Refusing non-alert index pattern {index_pattern!r}; "
            "must match 'wazuh-alerts-4.x-*'."
        )
    return index_pattern


def build_alert_search_body(
    query_filter: Optional[AlertQueryFilter] = None,
    *,
    page_size: int = 100,
    search_after: Optional[List[Any]] = None,
) -> Dict[str, Any]:
    """Build an OpenSearch/Wazuh Indexer DSL query with deterministic sort.

    Sorting by `(@timestamp asc, _id asc)` guarantees lossless `search_after`
    pagination even when multiple alerts share the exact same millisecond.
    """
    if page_size <= 0 or page_size > 10000:
        raise ValueError("page_size must be between 1 and 10000")

    filters: List[Dict[str, Any]] = []
    if query_filter is not None:
        if query_filter.rule_ids:
            filters.append({"terms": {"rule.id": list(query_filter.rule_ids)}})
        if query_filter.rule_groups:
            filters.append({"terms": {"rule.groups": list(query_filter.rule_groups)}})
        if query_filter.agent_name:
            filters.append({"term": {"agent.name": query_filter.agent_name}})
        if query_filter.mitre_techniques:
            filters.append({"terms": {"rule.mitre.id": list(query_filter.mitre_techniques)}})

        level_range: Dict[str, int] = {}
        if query_filter.min_level is not None:
            level_range["gte"] = query_filter.min_level
        if query_filter.max_level is not None:
            level_range["lte"] = query_filter.max_level
        if level_range:
            filters.append({"range": {"rule.level": level_range}})

        ts_range: Dict[str, str] = {}
        if query_filter.time_from:
            ts_range["gte"] = query_filter.time_from
        if query_filter.time_to:
            ts_range["lte"] = query_filter.time_to
        if ts_range:
            filters.append({"range": {"@timestamp": ts_range}})

    query: Dict[str, Any] = (
        {"bool": {"filter": filters}} if filters else {"match_all": {}}
    )
    body: Dict[str, Any] = {
        "size": page_size,
        "track_total_hits": True,
        "query": query,
        "sort": [
            {"@timestamp": {"order": "asc"}},
            {"_id": {"order": "asc"}},
        ],
    }
    if search_after is not None:
        body["search_after"] = list(search_after)
    return body


def iter_alert_pages(
    client: Any,
    query_filter: Optional[AlertQueryFilter] = None,
    *,
    page_size: int = 100,
    index_pattern: Optional[str] = None,
) -> Iterator[List[Dict[str, Any]]]:
    """Yield pages of raw Indexer hit dictionaries until exhausted."""
    search_after: Optional[List[Any]] = None

    while True:
        body = build_alert_search_body(
            query_filter=query_filter,
            page_size=page_size,
            search_after=search_after,
        )
        response = client.search_alerts_page(body, index_pattern=index_pattern)
        hits = response.get("hits", {}).get("hits", [])
        if not hits:
            break

        yield hits

        last_sort = hits[-1].get("sort")
        if not last_sort or len(hits) < page_size:
            break
        search_after = last_sort


def extract_hit_total(response: Dict[str, Any]) -> Tuple[int, str]:
    """Extract (total_value, relation) from an Indexer search response."""
    total = response.get("hits", {}).get("total", 0)
    if isinstance(total, dict):
        return int(total.get("value", 0)), str(total.get("relation", "eq"))
    return int(total), "eq"
