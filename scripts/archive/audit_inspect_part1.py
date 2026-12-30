"""Offline parsing, field-coverage, and semantic inspection helper for Phase 3.5 audit.

Read-only with respect to the original dataset, staging files, SQLite DB, and Wazuh.
"""

from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.config import DEFAULT_DATASET_PATH
from wazuh_soar.normalizer import is_lsass_target_event, to_wazuh_json
from wazuh_soar.parser import parse_xml_log_file

EXPECTED_FIELDS_BY_EID: Dict[str, List[str]] = {
    "1": ["Image", "CommandLine", "ParentImage", "ParentCommandLine", "ProcessId", "ParentProcessId", "User", "Hashes", "ProcessGuid", "ParentProcessGuid"],
    "3": ["Image", "DestinationIp", "DestinationPort", "Protocol", "SourceIp", "SourcePort", "Initiated"],
    "4": ["UtcTime", "State", "Version", "SchemaVersion"],
    "5": ["Image", "ProcessId", "ProcessGuid", "UtcTime"],
    "6": ["ImageLoaded", "Hashes", "Signed", "Signature", "SignatureStatus"],
    "8": ["SourceImage", "TargetImage", "StartAddress", "StartModule", "StartFunction", "SourceProcessGuid", "TargetProcessGuid", "NewThreadId"],
    "10": ["SourceImage", "TargetImage", "GrantedAccess", "CallTrace", "SourceProcessGUID", "TargetProcessGUID", "SourceProcessId", "TargetProcessId"],
    "11": ["Image", "TargetFilename", "CreationUtcTime", "ProcessId", "ProcessGuid"],
    "12": ["EventType", "Image", "TargetObject", "ProcessId", "ProcessGuid"],
    "13": ["EventType", "Image", "TargetObject", "Details", "ProcessId", "ProcessGuid"],
    "16": ["UtcTime", "Configuration", "ConfigurationFileHash"],
    "22": ["Image", "QueryName", "QueryStatus", "QueryResults", "ProcessId", "ProcessGuid"],
}


def main() -> None:
    res = parse_xml_log_file(DEFAULT_DATASET_PATH)

    # 1. Duplicate checks (exact XML fingerprint + (Computer, EventRecordID))
    fp_counts = Counter(e.record_fingerprint for e in res.events)
    rec_id_counts = Counter((e.system.computer, e.system.event_record_id) for e in res.events)
    dup_fps = {k: v for k, v in fp_counts.items() if v > 1}
    dup_rids = {f"{k[0]}:{k[1]}": v for k, v in rec_id_counts.items() if v > 1}

    # Check raw XML preservation & System field coverage
    sys_fields = [
        "provider_name", "provider_guid", "event_id", "version", "level",
        "task", "opcode", "keywords", "time_created", "event_record_id",
        "execution_process_id", "execution_thread_id", "channel", "computer",
        "security_user_id",
    ]
    sys_coverage = {}
    for sf in sys_fields:
        present = sum(1 for e in res.events if getattr(e.system, sf) not in (None, ""))
        sys_coverage[sf] = {"present": present, "total": len(res.events)}

    # 2. Per-EventID field coverage
    by_eid: Dict[str, List[Any]] = defaultdict(list)
    for e in res.events:
        by_eid[e.system.event_id or "MISSING"].append(e)

    eid_field_cov = {}
    for eid, evs in sorted(by_eid.items(), key=lambda x: int(x[0]) if x[0].isdigit() else 999):
        all_keys = sorted({k for e in evs for k in e.event_data.keys()})
        key_stats = {}
        for k in all_keys:
            present = sum(1 for e in evs if k in e.event_data)
            non_empty = sum(1 for e in evs if e.event_data.get(k, "") not in ("", "-"))
            dash = sum(1 for e in evs if e.event_data.get(k) == "-")
            empty = sum(1 for e in evs if k in e.event_data and e.event_data.get(k) == "")
            key_stats[k] = {"present": present, "non_empty_non_dash": non_empty, "dash": dash, "empty": empty}
        eid_field_cov[eid] = {
            "count": len(evs),
            "expected_checked": EXPECTED_FIELDS_BY_EID.get(eid, []),
            "fields": key_stats,
        }

    # 3. Event ID 10 deep dive
    eid10 = by_eid["10"]
    eid10_lsass = [e for e in eid10 if is_lsass_target_event(e)]
    eid10_non_lsass = [e for e in eid10 if not is_lsass_target_event(e)]

    print("=== PARSING SUMMARY ===")
    print(f"Total lines: {res.total_lines}, Blank: {res.blank_lines}, Parsed: {len(res.events)}, Malformed: {len(res.malformed)}")
    print(f"Single-line: {len(res.single_line_events)}, Multiline: {len(res.multiline_events)}")
    print(f"Duplicate XML fingerprints: {len(dup_fps)}, Duplicate (Computer, EventRecordID): {len(dup_rids)}")
    if dup_rids:
        print("Sample duplicate (Computer, RecordID):", list(dup_rids.items())[:10])
    print("System field coverage:", json.dumps(sys_coverage))

    print("\n=== FIELD COVERAGE (KEY FIELDS) ===")
    for eid, info in eid_field_cov.items():
        print(f"EID {eid} (n={info['count']}):")
        for k in info["expected_checked"]:
            st = info["fields"].get(k)
            print(f"  {k}: {st}")
        missing_keys = [k for k in info["fields"] if info["fields"][k]["present"] < info["count"]]
        if missing_keys:
            print(f"  [partial keys < count]: {missing_keys}")

    print("\n=== EID 10 SEMANTICS ===")
    print(f"Total EID 10: {len(eid10)} | LSASS target: {len(eid10_lsass)} | Non-LSASS target: {len(eid10_non_lsass)}")
    print("All access masks (overall):", Counter(e.event_data.get("GrantedAccess", "") for e in eid10).most_common(20))
    print("Top 15 SourceImage (overall):", Counter(e.event_data.get("SourceImage", "") for e in eid10).most_common(15))
    print("Top 15 TargetImage (overall):", Counter(e.event_data.get("TargetImage", "") for e in eid10).most_common(15))
    print("\nLSASS EID 10 (Computer, SourceImage, GrantedAccess, CallTrace hints):")
    lsass_detail = defaultdict(list)
    for e in eid10_lsass:
        ct = e.event_data.get("CallTrace", "")
        hints = []
        for marker in ("dbgcore", "dbghelp", "comsvcs", "UNKNOWN(", "mimikatz", "wce", "dumpert", "procdump", "lsasrv", "taskmgr"):
            if marker.lower() in ct.lower():
                hints.append(marker)
        key = (e.system.computer, e.event_data.get("SourceImage", ""), e.event_data.get("GrantedAccess", ""), ",".join(hints))
        lsass_detail[key].append(e.system.event_record_id)
    for k, rids in sorted(lsass_detail.items(), key=lambda x: -len(x[1])):
        print(f"  n={len(rids):3d} | comp={k[0]} | acc={k[2]:9s} | src={k[1]} | ct_hints=[{k[3]}] | sample_rid={rids[0]}")

    # Check non-LSASS EID 10 targeting explorer.exe, mstsc.exe, winlogon.exe, powershell.exe, etc.
    print("\nNon-LSASS EID 10 targeting notable processes (explorer/mstsc/winlogon/csrss/services/smss):")
    notable_non_lsass = Counter()
    for e in eid10_non_lsass:
        tgt = e.event_data.get("TargetImage", "")
        if any(p in tgt.lower() for p in ("explorer.exe", "mstsc.exe", "winlogon.exe", "csrss.exe", "services.exe", "smss.exe")):
            notable_non_lsass[(e.event_data.get("SourceImage", ""), tgt, e.event_data.get("GrantedAccess", ""))] += 1
    for k, c in notable_non_lsass.most_common(25):
        print(f"  n={c:3d} | acc={k[2]:9s} | {k[0]} -> {k[1]}")

    # Check rare/unusual SourceImages in non-LSASS EID 10 (e.g. AtomicRedTeam, Temp, Users)
    print("\nNon-LSASS EID 10 with SourceImage in AtomicRedTeam/Temp/Users:")
    unusual_non_lsass = Counter()
    for e in eid10_non_lsass:
        src = e.event_data.get("SourceImage", "")
        if any(p in src.lower() for p in ("atomicredteam", "\\temp\\", "\\users\\")):
            unusual_non_lsass[(src, e.event_data.get("TargetImage", ""), e.event_data.get("GrantedAccess", ""))] += 1
    for k, c in unusual_non_lsass.most_common(25):
        print(f"  n={c:3d} | acc={k[2]:9s} | {k[0]} -> {k[1]}")

    print("\n=== EID 8 SEMANTICS (n=%d) ===" % len(by_eid["8"]))
    eid8_summary = Counter(
        (e.system.computer, e.event_data.get("SourceImage", ""), e.event_data.get("TargetImage", ""),
         e.event_data.get("StartModule", ""), e.event_data.get("StartFunction", ""),
         e.event_data.get("SourceProcessGuid", ""))
        for e in by_eid["8"]
    )
    for k, c in eid8_summary.most_common():
        print(f"  n={c:3d} | comp={k[0]} | {k[1]} -> {k[2]} | mod={k[3]} fn={k[4]} srcGuid={k[5]}")
    # Correlate EID 8 SourceProcessGuid with EID 10 SourceProcessGUID and EID 1 ProcessGuid
    eid8_guids = {e.event_data.get("SourceProcessGuid", "").lower() for e in by_eid["8"]}
    eid10_matching_guid = [e for e in eid10 if e.event_data.get("SourceProcessGUID", "").lower() in eid8_guids]
    eid1_matching_guid = [e for e in by_eid["1"] if e.event_data.get("ProcessGuid", "").lower() in eid8_guids]
    print(f"  EID 8 GUID matches in EID 10: {len(eid10_matching_guid)}, in EID 1: {len(eid1_matching_guid)}")
    for e in eid1_matching_guid:
        print(f"    Matched EID 1: RID={e.system.event_record_id} Image={e.event_data.get('Image')} Cmd={e.event_data.get('CommandLine')} Parent={e.event_data.get('ParentImage')}")


if __name__ == "__main__":
    main()
