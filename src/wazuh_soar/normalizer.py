"""Event normalization, nanosecond timestamp parsing, and Wazuh JSON mapping.

Important separation of concerns:
- `to_normalized_dict()` keeps exact original XML field names and raw XML for
  SOAR-side evidence preservation and validation.
- `to_wazuh_json()` maps the same preserved values into Wazuh's EventChannel
  JSON field naming (`win.system.*` / `win.eventdata.*`) so Wazuh's JSON
  decoder extracts structured fields without altering timestamps or values.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

from .models import ParsedEvent

_ISO_TS_RE = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})[T ](?P<time>\d{2}:\d{2}:\d{2})"
    r"(?:\.(?P<frac>\d+))?(?P<tz>Z|[+-]\d{2}:\d{2})?$"
)


def parse_windows_timestamp_ns(timestamp: Optional[str]) -> Optional[int]:
    """Convert a Windows ISO-8601 timestamp into integer UTC nanoseconds.

    Python's `datetime.fromisoformat` truncates or rejects fractional seconds
    beyond microseconds (Windows Sysmon emits 7–9 fractional digits). This
    helper computes an exact integer sort key WITHOUT mutating the original
    timestamp string stored in the event.
    """
    if not timestamp:
        return None
    match = _ISO_TS_RE.match(timestamp.strip())
    if not match:
        return None

    tz_part = match.group("tz") or "Z"
    if tz_part == "Z":
        tz_part = "+00:00"
    base_dt = datetime.fromisoformat(f"{match.group('date')}T{match.group('time')}{tz_part}")
    base_seconds = int(base_dt.astimezone(timezone.utc).timestamp())

    frac = match.group("frac") or ""
    nanos = int((frac + "000000000")[:9])
    return base_seconds * 1_000_000_000 + nanos


def chronological_sort_key(event: ParsedEvent) -> Tuple[int, int, str, int, int]:
    """Deterministic chronological sort key preserving tie-breakers."""
    ts_ns = parse_windows_timestamp_ns(event.system.time_created)
    has_ts = 0 if ts_ns is not None else 1
    record_id_str = event.system.event_record_id or ""
    record_id = int(record_id_str) if record_id_str.isdigit() else 0
    return (
        has_ts,
        ts_ns if ts_ns is not None else 0,
        event.system.computer or "",
        record_id,
        event.start_line,
    )


def _to_lower_camel(field_name: str) -> str:
    """Convert PascalCase Sysmon Data Name to Wazuh camelCase field key.

    Examples:
        TargetImage -> targetImage
        SourceImage -> sourceImage
        GrantedAccess -> grantedAccess
        CallTrace -> callTrace
    """
    if not field_name:
        return field_name
    return field_name[0].lower() + field_name[1:]


def to_normalized_dict(
    event: ParsedEvent,
    *,
    include_raw_xml: bool = True,
) -> Dict[str, Any]:
    """Return the internal SOAR normalized event representation."""
    sys_f = event.system
    payload: Dict[str, Any] = {
        "system": {
            "provider": {
                "name": sys_f.provider_name,
                "guid": sys_f.provider_guid,
            },
            "event_id": sys_f.event_id,
            "version": sys_f.version,
            "level": sys_f.level,
            "task": sys_f.task,
            "opcode": sys_f.opcode,
            "keywords": sys_f.keywords,
            "time_created": sys_f.time_created,
            "event_record_id": sys_f.event_record_id,
            "correlation": sys_f.correlation,
            "execution": {
                "process_id": sys_f.execution_process_id,
                "thread_id": sys_f.execution_thread_id,
            },
            "channel": sys_f.channel,
            "computer": sys_f.computer,
            "security": {
                "user_id": sys_f.security_user_id,
            },
        },
        "event_data": dict(event.event_data),
        "source_metadata": {
            "source_file": event.source_file,
            "start_line": event.start_line,
            "end_line": event.end_line,
            "is_multiline": event.is_multiline,
            "record_fingerprint": event.record_fingerprint,
        },
    }
    if event.unnamed_data:
        payload["unnamed_data"] = list(event.unnamed_data)
    if include_raw_xml:
        payload["raw_xml"] = event.raw_xml
    return payload


def to_wazuh_json(
    event: ParsedEvent,
    *,
    include_raw_xml: bool = False,
    replayed_at: Optional[str] = None,
    soar_provenance: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Map a parsed event into Wazuh's `win.system` / `win.eventdata` JSON shape.

    All original field values and `systemTime` are preserved verbatim.
    Optional replay metadata is isolated under `soar_replay` so analysts can
    clearly distinguish original telemetry from replay-adapter metadata.
    """
    sys_f = event.system
    win_system: Dict[str, Any] = {}

    if sys_f.provider_name is not None:
        win_system["providerName"] = sys_f.provider_name
    if sys_f.provider_guid is not None:
        win_system["providerGuid"] = sys_f.provider_guid
    if sys_f.event_id is not None:
        win_system["eventID"] = sys_f.event_id
    if sys_f.version is not None:
        win_system["version"] = sys_f.version
    if sys_f.level is not None:
        win_system["level"] = sys_f.level
    if sys_f.task is not None:
        win_system["task"] = sys_f.task
    if sys_f.opcode is not None:
        win_system["opcode"] = sys_f.opcode
    if sys_f.keywords is not None:
        win_system["keywords"] = sys_f.keywords
    if sys_f.time_created is not None:
        win_system["systemTime"] = sys_f.time_created
    if sys_f.event_record_id is not None:
        win_system["eventRecordID"] = sys_f.event_record_id
    if sys_f.execution_process_id is not None:
        win_system["processID"] = sys_f.execution_process_id
    if sys_f.execution_thread_id is not None:
        win_system["threadID"] = sys_f.execution_thread_id
    if sys_f.channel is not None:
        win_system["channel"] = sys_f.channel
    if sys_f.computer is not None:
        win_system["computer"] = sys_f.computer
    if sys_f.security_user_id is not None:
        win_system["securityUserID"] = sys_f.security_user_id
    if sys_f.correlation:
        win_system["correlation"] = dict(sys_f.correlation)

    win_eventdata: Dict[str, str] = {
        _to_lower_camel(k): v for k, v in event.event_data.items()
    }

    doc: Dict[str, Any] = {
        "win": {
            "system": win_system,
            "eventdata": win_eventdata,
        },
        "soar_replay": {
            "fingerprint": event.record_fingerprint,
            "source_file": event.source_file,
            "start_line": event.start_line,
            "end_line": event.end_line,
            "is_multiline": event.is_multiline,
        },
    }
    if replayed_at is not None:
        doc["soar_replay"]["replayed_at"] = replayed_at
    if include_raw_xml:
        doc["soar_replay"]["raw_xml"] = event.raw_xml
    if soar_provenance is not None:
        doc["soar_provenance"] = dict(soar_provenance)
    return doc


def is_lsass_target_event(event: ParsedEvent) -> bool:
    """Return True if the event's TargetImage references lsass.exe."""
    target = event.event_data.get("TargetImage", "")
    return "lsass.exe" in target.lower()
