"""Read-only staging copy and controlled chronological replay adapter.

Guarantees:
- Never modifies the original dataset file.
- Creates a SHA-256-verified staging copy before replaying.
- Orders events chronologically without altering original `TimeCreated` values.
- Supports configurable replay speed, delay capping, batch limits, Event ID /
  LSASS filters, pause/resume (via Ctrl+C or `threading.Event`), error logging,
  and fingerprint-based deduplication via persistent state.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple, Union

from .models import MalformedRecord, ParsedEvent
from .normalizer import (
    chronological_sort_key,
    is_lsass_target_event,
    parse_windows_timestamp_ns,
    to_normalized_dict,
    to_wazuh_json,
)
from .parser import parse_xml_log_file


def sha256_file(path: Union[str, Path]) -> str:
    """Compute SHA-256 digest of a file using chunked reads."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create_staging_copy(
    source_path: Union[str, Path],
    staging_path: Union[str, Path],
) -> Tuple[Path, str, int]:
    """Copy the original dataset to staging and verify byte-for-byte integrity."""
    src = Path(source_path)
    dst = Path(staging_path)
    if not src.exists():
        raise FileNotFoundError(f"Original dataset not found: {src}")
    if src.resolve() == dst.resolve():
        raise ValueError("Staging destination must not equal the original dataset path")

    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)

    src_hash = sha256_file(src)
    dst_hash = sha256_file(dst)
    if src_hash != dst_hash:
        raise RuntimeError(
            f"Staging copy checksum mismatch: source={src_hash} dest={dst_hash}"
        )
    return dst, dst_hash, dst.stat().st_size


@dataclass
class ReplayConfig:
    """Parameters controlling a single replay run."""

    source_path: Path
    output_path: Path
    state_path: Path
    errors_path: Path
    speed: float = 0.0  # 0 = instant (no sleep); >0 = real-time / speed
    max_delay_seconds: float = 1.0  # Cap large historical gaps between events
    limit: Optional[int] = None
    offset: int = 0
    event_ids: Optional[Set[str]] = None
    only_lsass_target: bool = False
    sort_chronological: bool = True
    output_format: str = "wazuh_json"  # wazuh_json | normalized_json | xml
    include_raw_xml: bool = False
    reset_state: bool = False
    pause_event: Optional[threading.Event] = None


@dataclass
class ReplayReport:
    """Summary counters produced by a replay run."""

    records_read: int = 0
    records_malformed: int = 0
    records_matched_filter: int = 0
    records_skipped_duplicates: int = 0
    records_written: int = 0
    status: str = "completed"
    output_path: str = ""
    state_path: str = ""
    errors_path: str = ""
    sample_timestamps: List[str] = field(default_factory=list)


def _load_state(state_path: Path, reset_state: bool) -> Dict[str, object]:
    if reset_state or not state_path.exists():
        return {
            "replayed_fingerprints": [],
            "total_written": 0,
            "total_skipped_duplicates": 0,
            "last_event_time": None,
            "last_computer": None,
            "last_event_record_id": None,
            "status": "initialized",
            "updated_at": None,
        }
    return json.loads(state_path.read_text(encoding="utf-8"))


def _save_state(
    state_path: Path,
    state: Dict[str, object],
    seen: Set[str],
    status: str,
) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state["replayed_fingerprints"] = sorted(seen)
    state["status"] = status
    state["updated_at"] = datetime.now(timezone.utc).isoformat()
    state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")


def _log_malformed(errors_path: Path, records: List[MalformedRecord]) -> None:
    if not records:
        return
    errors_path.parent.mkdir(parents=True, exist_ok=True)
    with errors_path.open("a", encoding="utf-8") as handle:
        for rec in records:
            entry = {
                "logged_at": datetime.now(timezone.utc).isoformat(),
                "source_file": rec.source_file,
                "start_line": rec.start_line,
                "end_line": rec.end_line,
                "reason": rec.reason,
                "preview": rec.preview,
            }
            handle.write(json.dumps(entry) + "\n")


def _format_event(event: ParsedEvent, config: ReplayConfig) -> str:
    replayed_at = datetime.now(timezone.utc).isoformat()
    if config.output_format == "wazuh_json":
        doc = to_wazuh_json(
            event,
            include_raw_xml=config.include_raw_xml,
            replayed_at=replayed_at,
        )
        return json.dumps(doc, ensure_ascii=False)
    if config.output_format == "normalized_json":
        doc = to_normalized_dict(event, include_raw_xml=True)
        return json.dumps(doc, ensure_ascii=False)
    if config.output_format == "xml":
        # Collapse embedded newlines so each line holds one <Event> record for line-based logs.
        return event.raw_xml.replace("\r\n", "&#xD;&#xA;").replace("\n", "&#xA;")
    raise ValueError(f"Unsupported output_format: {config.output_format}")


def _matches_filter(event: ParsedEvent, config: ReplayConfig) -> bool:
    if config.event_ids and (event.system.event_id or "") not in config.event_ids:
        return False
    if config.only_lsass_target and not is_lsass_target_event(event):
        return False
    return True


def run_replay(config: ReplayConfig) -> ReplayReport:
    """Replay events from the staging dataset into the replay output file."""
    if config.speed < 0:
        raise ValueError("Replay speed must be >= 0 (0 means instant/max speed)")
    if config.limit is not None and config.limit < 0:
        raise ValueError("Replay limit must be >= 0")

    parse_result = parse_xml_log_file(config.source_path)
    _log_malformed(config.errors_path, parse_result.malformed)

    events = list(parse_result.events)
    if config.sort_chronological:
        events.sort(key=chronological_sort_key)

    filtered = [ev for ev in events if _matches_filter(ev, config)]
    selected = filtered[config.offset :]

    state = _load_state(config.state_path, config.reset_state)
    seen: Set[str] = set(state.get("replayed_fingerprints", []))  # type: ignore[arg-type]

    report = ReplayReport(
        records_read=len(parse_result.events),
        records_malformed=len(parse_result.malformed),
        records_matched_filter=len(filtered),
        output_path=str(config.output_path),
        state_path=str(config.state_path),
        errors_path=str(config.errors_path),
    )

    config.output_path.parent.mkdir(parents=True, exist_ok=True)
    open_mode = "w" if config.reset_state else "a"

    prev_ts_ns: Optional[int] = None
    status = "completed"

    try:
        with config.output_path.open(open_mode, encoding="utf-8", newline="\n") as out:
            for event in selected:
                if config.limit is not None and report.records_written >= config.limit:
                    break

                if config.pause_event is not None and config.pause_event.is_set():
                    status = "paused"
                    break

                if event.record_fingerprint in seen:
                    report.records_skipped_duplicates += 1
                    state["total_skipped_duplicates"] = (
                        int(state.get("total_skipped_duplicates", 0)) + 1  # type: ignore[arg-type]
                    )
                    continue

                if config.speed > 0:
                    curr_ts_ns = parse_windows_timestamp_ns(event.system.time_created)
                    if prev_ts_ns is not None and curr_ts_ns is not None:
                        delta_s = (curr_ts_ns - prev_ts_ns) / 1_000_000_000.0
                        if delta_s > 0:
                            sleep_s = min(delta_s / config.speed, config.max_delay_seconds)
                            if sleep_s > 0:
                                time.sleep(sleep_s)
                    prev_ts_ns = curr_ts_ns

                out.write(_format_event(event, config) + "\n")
                out.flush()

                seen.add(event.record_fingerprint)
                report.records_written += 1
                state["total_written"] = int(state.get("total_written", 0)) + 1  # type: ignore[arg-type]
                state["last_event_time"] = event.system.time_created
                state["last_computer"] = event.system.computer
                state["last_event_record_id"] = event.system.event_record_id

                if event.system.time_created and len(report.sample_timestamps) < 5:
                    report.sample_timestamps.append(event.system.time_created)
    except KeyboardInterrupt:
        status = "paused"
    finally:
        report.status = status
        _save_state(config.state_path, state, seen, status)

    return report
