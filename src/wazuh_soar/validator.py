"""Dataset validation against expected structure and integrity invariants."""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Union

from .normalizer import is_lsass_target_event, parse_windows_timestamp_ns
from .parser import parse_xml_log_file

_DATA_TAG_RE = re.compile(r"<Data\s+Name=")


def validate_dataset(dataset_path: Union[str, Path]) -> Dict[str, Any]:
    """Parse and validate a Sysmon XML log file, returning structured metrics."""
    result = parse_xml_log_file(dataset_path)

    event_ids = Counter(ev.system.event_id or "MISSING" for ev in result.events)
    providers = Counter(ev.system.provider_name or "MISSING" for ev in result.events)
    channels = Counter(ev.system.channel or "MISSING" for ev in result.events)
    computers = Counter(ev.system.computer or "MISSING" for ev in result.events)

    lsass_all = [ev for ev in result.events if is_lsass_target_event(ev)]
    lsass_eid10 = [ev for ev in lsass_all if ev.system.event_id == "10"]
    lsass_other = [ev for ev in lsass_all if ev.system.event_id != "10"]

    lsass_source_access = Counter(
        (
            ev.event_data.get("SourceImage", ""),
            ev.event_data.get("GrantedAccess", ""),
        )
        for ev in lsass_eid10
    )

    timestamps = [ev.system.time_created for ev in result.events if ev.system.time_created]
    ts_ns_values = [
        parse_windows_timestamp_ns(ev.system.time_created) for ev in result.events
    ]
    valid_ts_ns = [t for t in ts_ns_values if t is not None]
    is_chronological = all(
        valid_ts_ns[i] <= valid_ts_ns[i + 1] for i in range(len(valid_ts_ns) - 1)
    )

    # Verify zero <Data Name='...'> fields were dropped during parsing.
    field_mismatch_count = 0
    for ev in result.events:
        raw_count = len(_DATA_TAG_RE.findall(ev.raw_xml))
        if raw_count != len(ev.event_data):
            field_mismatch_count += 1

    # Check uniqueness of SHA-256 fingerprints.
    fingerprints = {ev.record_fingerprint for ev in result.events}
    multiline_info: List[Dict[str, Any]] = [
        {
            "event_id": ev.system.event_id,
            "event_record_id": ev.system.event_record_id,
            "computer": ev.system.computer,
            "time_created": ev.system.time_created,
            "start_line": ev.start_line,
            "end_line": ev.end_line,
            "line_span": ev.end_line - ev.start_line + 1,
            "field_count": len(ev.event_data),
        }
        for ev in result.multiline_events
    ]

    summary: Dict[str, Any] = {
        "source_file": result.source_file,
        "total_lines": result.total_lines,
        "blank_lines": result.blank_lines,
        "total_events": len(result.events),
        "single_line_events": len(result.single_line_events),
        "multiline_events": len(result.multiline_events),
        "multiline_details": multiline_info,
        "malformed_count": len(result.malformed),
        "malformed_records": [
            {
                "start_line": m.start_line,
                "end_line": m.end_line,
                "reason": m.reason,
                "preview": m.preview,
            }
            for m in result.malformed[:20]
        ],
        "unique_fingerprints": len(fingerprints),
        "field_count_mismatches": field_mismatch_count,
        "event_id_distribution": dict(event_ids.most_common()),
        "providers": dict(providers.most_common()),
        "channels": dict(channels.most_common()),
        "computers": dict(computers.most_common()),
        "timestamp_summary": {
            "count_with_timestamp": len(timestamps),
            "first_in_file": timestamps[0] if timestamps else None,
            "last_in_file": timestamps[-1] if timestamps else None,
            "min_timestamp": min(timestamps) if timestamps else None,
            "max_timestamp": max(timestamps) if timestamps else None,
            "is_chronological_in_file": is_chronological,
        },
        "lsass_target_summary": {
            "total_target_lsass_events": len(lsass_all),
            "event_id_10_target_lsass": len(lsass_eid10),
            "non_event_id_10_target_lsass": len(lsass_other),
            "non_event_id_10_ids": dict(
                Counter(ev.system.event_id or "MISSING" for ev in lsass_other)
            ),
            "eid10_source_access_pairs": [
                {"source_image": src, "granted_access": acc, "count": cnt}
                for (src, acc), cnt in lsass_source_access.most_common()
            ],
        },
    }
    return summary


def write_validation_json(summary: Dict[str, Any], output_path: Union[str, Path]) -> Path:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return out
