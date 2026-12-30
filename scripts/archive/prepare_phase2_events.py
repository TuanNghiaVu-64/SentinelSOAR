"""Extract the 3 controlled Phase 2 test events plus 2 boundary logtest events."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.config import DEFAULT_STAGING_DATASET_COPY, DEFAULT_STAGING_DIR
from wazuh_soar.normalizer import is_lsass_target_event, to_wazuh_json
from wazuh_soar.parser import parse_xml_log_file


def main() -> None:
    res = parse_xml_log_file(DEFAULT_STAGING_DATASET_COPY)

    ev_benign = next(
        e
        for e in res.events
        if e.system.event_id == "10"
        and is_lsass_target_event(e)
        and e.event_data.get("SourceImage", "").lower() == r"c:\windows\system32\svchost.exe"
        and e.event_data.get("GrantedAccess", "").lower() == "0x1400"
    )
    ev_suspicious = next(
        e
        for e in res.events
        if e.system.event_id == "10"
        and is_lsass_target_event(e)
        and "procdump64.exe" in e.event_data.get("SourceImage", "").lower()
        and e.event_data.get("GrantedAccess", "").lower() == "0x1fffff"
    )
    ev_eid8 = next(
        e
        for e in res.events
        if e.system.event_id == "8" and is_lsass_target_event(e)
    )
    ev_non_lsass = next(
        e
        for e in res.events
        if e.system.event_id == "10" and not is_lsass_target_event(e)
    )
    ev_taskmgr = next(
        e
        for e in res.events
        if e.system.event_id == "10"
        and is_lsass_target_event(e)
        and e.event_data.get("SourceImage", "").lower() == r"c:\windows\system32\taskmgr.exe"
        and e.event_data.get("GrantedAccess", "").lower() == "0x1fffff"
    )

    now = datetime.now(timezone.utc).isoformat()

    test_out = DEFAULT_STAGING_DIR / "phase2_test_events.jsonl"
    with test_out.open("w", encoding="utf-8", newline="\n") as handle:
        for ev in (ev_benign, ev_suspicious, ev_eid8):
            handle.write(json.dumps(to_wazuh_json(ev, replayed_at=now), ensure_ascii=False) + "\n")

    extra_out = DEFAULT_STAGING_DIR / "phase2_extra_logtest.jsonl"
    with extra_out.open("w", encoding="utf-8", newline="\n") as handle:
        for ev in (ev_non_lsass, ev_taskmgr):
            handle.write(json.dumps(to_wazuh_json(ev, replayed_at=now), ensure_ascii=False) + "\n")

    for label, ev in (
        ("benign_eid10", ev_benign),
        ("suspicious_eid10", ev_suspicious),
        ("lsass_eid8", ev_eid8),
        ("non_lsass_eid10", ev_non_lsass),
        ("taskmgr_eid10", ev_taskmgr),
    ):
        print(
            f"{label}: EID={ev.system.event_id} RID={ev.system.event_record_id} "
            f"TS={ev.system.time_created} COMP={ev.system.computer} "
            f"SRC={ev.event_data.get('SourceImage')} TGT={ev.event_data.get('TargetImage')} "
            f"ACC={ev.event_data.get('GrantedAccess', 'N/A')}"
        )


if __name__ == "__main__":
    main()
