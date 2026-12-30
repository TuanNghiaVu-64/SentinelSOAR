"""Inspect exact EID 1 and EID 11 patterns for Phase 3.6 candidate rule design."""

from __future__ import annotations

import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.config import DEFAULT_DATASET_PATH
from wazuh_soar.parser import parse_xml_log_file


def main() -> None:
    res = parse_xml_log_file(DEFAULT_DATASET_PATH)

    print("=== EID 1 MATCHING CREDUMP / LSASS / TOOL PATTERNS ===")
    for e in res.events:
        if e.system.event_id != "1":
            continue
        img = e.event_data.get("Image", "")
        orig = e.event_data.get("OriginalFileName", "")
        cmd = e.event_data.get("CommandLine", "").replace("\r", "").replace("\n", " | ")
        low = f"{img} {orig} {cmd}".lower()
        if any(
            k in low
            for k in (
                "sekurlsa", "comsvcs", "minidump", "procdump", "notprocdump",
                "pypykatz", "mimikatz", "wce", "dumpert", "lsass", "splunkd.exe",
            )
        ):
            if "program files\\splunkuniversalforwarder" in img.lower():
                continue
            print(
                f"RID={e.system.event_record_id:6s} comp={e.system.computer} "
                f"img={img} | orig={orig} | cmd={cmd[:240]}"
            )

    print("\n=== EID 11 MATCHING .dmp ===")
    for e in res.events:
        if e.system.event_id != "11":
            continue
        fn = e.event_data.get("TargetFilename", "")
        if ".dmp" in fn.lower():
            print(
                f"RID={e.system.event_record_id:6s} comp={e.system.computer} "
                f"img={e.event_data.get('Image')} | file={fn}"
            )

    print("\n=== EID 10 BOOT wininit/csrss FULL CALLTRACE ===")
    for e in res.events:
        if e.system.event_id == "10" and e.system.event_record_id in ("721", "722"):
            print(f"RID={e.system.event_record_id} src={e.event_data.get('SourceImage')} acc={e.event_data.get('GrantedAccess')}")
            print(f"  CT={e.event_data.get('CallTrace')}")

    print("\n=== EID 10 POWERSHELL LSASS FULL CALLTRACE ===")
    for e in res.events:
        if e.system.event_id == "10" and e.system.event_record_id == "1122":
            print(f"RID={e.system.event_record_id} src={e.event_data.get('SourceImage')} acc={e.event_data.get('GrantedAccess')}")
            print(f"  CT={e.event_data.get('CallTrace')}")


if __name__ == "__main__":
    main()
