"""Offline semantic inspection for Event IDs 1, 3, 4, 5, 6, 11, 12, 13, 16, 22."""

from __future__ import annotations

import sys
from collections import Counter, defaultdict
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.config import DEFAULT_DATASET_PATH
from wazuh_soar.parser import parse_xml_log_file


def main() -> None:
    res = parse_xml_log_file(DEFAULT_DATASET_PATH)
    by_eid = defaultdict(list)
    for e in res.events:
        by_eid[e.system.event_id or "MISSING"].append(e)

    print("=== EID 1: PROCESS CREATION (n=%d) ===" % len(by_eid["1"]))
    print("Top Images:", Counter(e.event_data.get("Image", "") for e in by_eid["1"]).most_common(25))
    print("\nNotable / Suspicious EID 1 events:")
    keywords = (
        "lsass", "procdump", "notprocdump", "dumpert", "wce", "comsvcs", "minidump",
        "mimikatz", "pypykatz", "atomicredteam", "t1003", "rundll32", "taskmgr",
        "644c305e", "encodedcommand", "invoke-atomic", "creddump", "sekurlsa", "reg save",
        "ntds", "sam", "system", "temp\\", "powershell", "cmd.exe", "cscript", "wscript"
    )
    seen_patterns = set()
    notable_eid1 = []
    for e in by_eid["1"]:
        img = e.event_data.get("Image", "")
        cmd = e.event_data.get("CommandLine", "")
        pimg = e.event_data.get("ParentImage", "")
        combined = f"{img} {cmd} {pimg}".lower()
        if any(kw in combined for kw in ("lsass", "procdump", "dumpert", "wce", "comsvcs", "minidump", "mimikatz", "pypykatz", "atomicredteam", "t1003", "rundll32", "taskmgr", "644c305e", "encodedcommand", "invoke-atomic", "creddump", "sekurlsa", "temp\\")):
            notable_eid1.append(e)
    print(f"Found {len(notable_eid1)} notable EID 1 events:")
    for e in notable_eid1:
        cmd_compact = e.event_data.get("CommandLine", "").replace("\r", "").replace("\n", "\\n")
        if len(cmd_compact) > 220:
            cmd_compact = cmd_compact[:220] + "..."
        print(f"  RID={e.system.event_record_id} comp={e.system.computer} ts={e.system.time_created} | parent={e.event_data.get('ParentImage')} -> img={e.event_data.get('Image')} | cmd={cmd_compact}")

    print("\n=== EID 11: FILE CREATION (n=%d) ===" % len(by_eid["11"]))
    print("Top Images:", Counter(e.event_data.get("Image", "") for e in by_eid["11"]).most_common(15))
    print("Notable EID 11 (dmp/lsass/atomic/temp/exe/zip/dll/ps1/txt):")
    for e in by_eid["11"]:
        fn = e.event_data.get("TargetFilename", "")
        img = e.event_data.get("Image", "")
        if any(k in (fn + " " + img).lower() for k in (".dmp", "lsass", "dumpert", "procdump", "wce", "mimikatz", "pypykatz", "atomicredteam", "644c305e", ".exe", ".zip")):
            print(f"  RID={e.system.event_record_id} comp={e.system.computer} | img={img} -> file={fn}")

    print("\n=== EID 3: NETWORK CONNECT (n=%d) ===" % len(by_eid["3"]))
    net_c = Counter((e.system.computer, e.event_data.get("Image", ""), e.event_data.get("Protocol", ""), e.event_data.get("DestinationIp", ""), e.event_data.get("DestinationPort", ""), e.event_data.get("DestinationHostname", "")) for e in by_eid["3"])
    for k, c in net_c.most_common():
        print(f"  n={c:3d} | comp={k[0]} | {k[1]} -> {k[2]}://{k[3]}:{k[4]} ({k[5]})")

    print("\n=== EID 22: DNS QUERY (n=%d) ===" % len(by_eid["22"]))
    dns_c = Counter((e.system.computer, e.event_data.get("Image", ""), e.event_data.get("QueryName", ""), e.event_data.get("QueryStatus", "")) for e in by_eid["22"])
    for k, c in dns_c.most_common():
        print(f"  n={c:3d} | comp={k[0]} | {k[1]} -> {k[2]} (status={k[3]})")

    print("\n=== EID 6: DRIVER LOAD (n=%d) ===" % len(by_eid["6"]))
    for e in by_eid["6"]:
        print(f"  RID={e.system.event_record_id} comp={e.system.computer} | {e.event_data.get('ImageLoaded')} | signed={e.event_data.get('Signed')} sig={e.event_data.get('Signature')} status={e.event_data.get('SignatureStatus')}")

    print("\n=== EID 12 & 13: REGISTRY (n12=%d, n13=%d) ===" % (len(by_eid["12"]), len(by_eid["13"])))
    for eid in ("12", "13"):
        reg_c = Counter((e.system.computer, e.event_data.get("Image", ""), e.event_data.get("TargetObject", ""), e.event_data.get("Details", "")) for e in by_eid[eid])
        print(f"  -- EID {eid} --")
        for k, c in reg_c.most_common(30):
            det = k[3][:80] if k[3] else ""
            print(f"    n={c:3d} | comp={k[0]} | {k[1]} -> {k[2]} | {det}")

    print("\n=== EID 4, 5, 16 ===")
    for eid in ("4", "5", "16"):
        for e in by_eid[eid]:
            print(f"  EID {eid} RID={e.system.event_record_id} comp={e.system.computer} | {e.event_data}")


if __name__ == "__main__":
    main()
