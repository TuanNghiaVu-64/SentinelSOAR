"""Normalization of raw Wazuh Indexer alert hits into `NormalizedAlert`.

Strict fidelity rules:
- Preserve the complete original Wazuh `_source` document untouched in `raw_alert`.
- Never invent values for absent fields — leave missing scalars as `None` (`null`)
  and missing lists as `[]`.
- Keep collecting agent identity (`agent_*`) cleanly separated from the original
  Windows host recorded inside the event (`source_computer`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from wazuh_soar.telemetry.provenance import extract_provenance_from_alert

from .deduplication import extract_hit_identity
from .models import NormalizedAlert


def _get_nested(data: Dict[str, Any], *keys: str) -> Any:
    current: Any = data
    for key in keys:
        if not isinstance(current, dict) or key not in current:
            return None
        current = current[key]
    return current


def _as_optional_str(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return str(value)


def _as_optional_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _as_str_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value if item is not None]
    if isinstance(value, str):
        return [value]
    return [str(value)]


def normalize_indexer_hit(hit: Dict[str, Any]) -> NormalizedAlert:
    """Convert one OpenSearch hit (`_index`, `_id`, `_source`) to `NormalizedAlert`."""
    alert_identity, index_name, doc_id = extract_hit_identity(hit)
    source = hit.get("_source")
    if not isinstance(source, dict):
        raise ValueError(f"Indexer hit {alert_identity!r} is missing '_source' object")

    manager_ts = _as_optional_str(source.get("timestamp"))
    indexed_ts = _as_optional_str(source.get("@timestamp"))
    prov = extract_provenance_from_alert(source)

    # Fallback cleanly for EID 1 (`image`) and EID 11 (`targetFilename`).
    source_image = _as_optional_str(
        _get_nested(source, "data", "win", "eventdata", "sourceImage")
    ) or _as_optional_str(_get_nested(source, "data", "win", "eventdata", "image"))
    target_image = _as_optional_str(
        _get_nested(source, "data", "win", "eventdata", "targetImage")
    ) or _as_optional_str(_get_nested(source, "data", "win", "eventdata", "targetFilename"))

    return NormalizedAlert(
        alert_identity=alert_identity,
        index_name=index_name,
        doc_id=doc_id,
        rule_id=_as_optional_str(_get_nested(source, "rule", "id")),
        rule_description=_as_optional_str(_get_nested(source, "rule", "description")),
        rule_level=_as_optional_int(_get_nested(source, "rule", "level")),
        rule_groups=_as_str_list(_get_nested(source, "rule", "groups")),
        mitre_ids=_as_str_list(_get_nested(source, "rule", "mitre", "id")),
        mitre_tactics=_as_str_list(_get_nested(source, "rule", "mitre", "tactic")),
        mitre_techniques=_as_str_list(_get_nested(source, "rule", "mitre", "technique")),
        agent_id=_as_optional_str(_get_nested(source, "agent", "id")),
        agent_name=_as_optional_str(_get_nested(source, "agent", "name")),
        agent_ip=_as_optional_str(_get_nested(source, "agent", "ip")),
        event_timestamp=_as_optional_str(
            _get_nested(source, "data", "win", "system", "systemTime")
        ),
        ingestion_timestamp=manager_ts or indexed_ts,
        indexed_timestamp=indexed_ts,
        source_computer=_as_optional_str(
            _get_nested(source, "data", "win", "system", "computer")
        ),
        event_id=_as_optional_str(
            _get_nested(source, "data", "win", "system", "eventID")
        ),
        event_record_id=_as_optional_str(
            _get_nested(source, "data", "win", "system", "eventRecordID")
        ),
        channel=_as_optional_str(
            _get_nested(source, "data", "win", "system", "channel")
        ),
        provider_name=_as_optional_str(
            _get_nested(source, "data", "win", "system", "providerName")
        ),
        source_image=source_image,
        target_image=target_image,
        granted_access=_as_optional_str(
            _get_nested(source, "data", "win", "eventdata", "grantedAccess")
        ),
        decoder_name=_as_optional_str(_get_nested(source, "decoder", "name")),
        run_id=prov.run_id,
        source_mode=prov.source_mode,
        source_ref_id=prov.source_ref_id,
        event_fingerprint=prov.event_fingerprint,
        raw_alert=source,
    )
