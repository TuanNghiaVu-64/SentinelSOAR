"""Inspect specific edge cases: CallTraces of RID 721/722/1122/5577/5579/205111/205113, dash fields, and multiline JSONL."""

from __future__ import annotations

import json
import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.config import DEFAULT_DATASET_PATH
from wazuh_soar.normalizer import to_wazuh_json
from wazuh_soar.parser import parse_xml_log_file


def main() -> None:
    res = parse_xml_log_file(DEFAULT_DATASET_PATH)

    target_rids = {"721", "722", "723", "848", "1122", "5417", "5433", "5435", "5574", "5576", "5577", "5579", "180182", "180193", "180195", "180232", "180243", "180245", "204847", "204848", "204849", "204850", "205111", "205113"}
    print("=== FULL CALLTRACE FOR KEY LSASS EID 10 EVENTS ===")
    for e in sorted(res.events, key=lambda x: (x.system.computer or "", int(x.system.event_record_id or 0))):
        if e.system.event_id == "10" and e.system.event_record_id in target_rids:
            print(
                f"RID={e.system.event_record_id} comp={e.system.computer} ts={e.system.time_created} "
                f"src={e.event_data.get('SourceImage')} srcPid={e.event_data.get('SourceProcessId')} "
                f"acc={e.event_data.get('GrantedAccess')}"
            )
            print(f"  CT={e.event_data.get('CallTrace')}")

    print("\n=== MULTILINE JSONL SINGLE-LINE INTEGRITY CHECK ===")
    for e in res.multiline_events:
        line = json.dumps(to_wazuh_json(e), ensure_ascii=False)
        decoded = json.loads(line)
        orig_cmd = e.event_data.get("CommandLine", "")
        roundtrip_cmd = decoded["win"]["eventdata"]["commandLine"]
        print(
            f"RID={e.system.event_record_id} raw_lines={e.start_line}-{e.end_line} "
            f"jsonl_has_raw_newline={chr(10) in line} cmd_roundtrip_equal={orig_cmd == roundtrip_cmd} "
            f"cmd_newlines={orig_cmd.count(chr(10))}"
        )

    print("\n=== EID 1 DASH ParentCommandLine ===")
    for e in res.events:
        if e.system.event_id == "1" and e.event_data.get("ParentCommandLine") == "-":
            print(f"RID={e.system.event_record_id} img={e.event_data.get('Image')} parent={e.event_data.get('ParentImage')}")

    print("\n=== EID 22 DASH QueryResults (sample 3 of 11) ===")
    dash_dns = [e for e in res.events if e.system.event_id == "22" and e.event_data.get("QueryResults") == "-"]
    print("Total EID 22 QueryResults='-':", len(dash_dns))
    for e in dash_dns[:5]:
        print(f"  RID={e.system.event_record_id} img={e.event_data.get('Image')} q={e.event_data.get('QueryName')} status={e.event_data.get('QueryStatus')}")

    print("\n=== EID 10 NOTPROCDUMP / PROCDUMP / DUMPERT CHECK ===")
    for e in res.events:
        if e.system.event_id == "10" and "lsass.exe" in e.event_data.get("TargetImage", "").lower():
            if "dump" in e.event_data.get("SourceImage", "").lower():
                print(f"  RID={e.system.event_record_id} comp={e.system.computer} src={e.event_data.get('SourceImage')} acc={e.event_data.get('GrantedAccess')}")

    print("\n=== COMPUTER TIME WINDOWS ===")
    for comp in sorted({e.system.computer for e in res.events}):
        ts = [e.system.time_created for e in res.events if e.system.computer == comp and e.system.time_created]
        print(f"  {comp}: n={len(ts)} min={min(ts)} max={max(ts)}")


if __name__ == "__main__":
    main()
