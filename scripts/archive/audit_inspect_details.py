"""Quick check of EID 11 dump/tool files and EID 10/8 correlations."""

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
        by_eid[e.system.event_id].append(e)

    print("=== EID 11: DUMP / CREDUMP / ATOMIC / PUBLIC / WCE FILES ===")
    for e in by_eid["11"]:
        img = e.event_data.get("Image", "")
        fn = e.event_data.get("TargetFilename", "")
        low = (img + " " + fn).lower()
        if any(
            k in low
            for k in (
                ".dmp", "dumpert", "procdump", "wce", "mimikatz", "pypykatz",
                "atomicredteam", "644c305e", "sandcat", "c:\\users\\public",
                ".zip", "lsass",
            )
        ):
            print(f"  RID={e.system.event_record_id:6s} comp={e.system.computer} | {img} -> {fn}")

    print("\n=== EID 10: NON-LSASS WITH 0x1fffff / 0x1410 / 0x40 COUNT ===")
    non_lsass_susp_masks = [
        e for e in by_eid["10"]
        if "lsass.exe" not in e.event_data.get("TargetImage", "").lower()
        and e.event_data.get("GrantedAccess", "").lower() in ("0x1fffff", "0x1410", "0x1010", "0x40", "0x1438", "0x143a")
    ]
    print(f"Count: {len(non_lsass_susp_masks)}")
    print("Top masks:", Counter(e.event_data.get("GrantedAccess", "").lower() for e in non_lsass_susp_masks))
    print("Top (Source, Target, Access):")
    c = Counter((e.event_data.get("SourceImage", ""), e.event_data.get("TargetImage", ""), e.event_data.get("GrantedAccess", "")) for e in non_lsass_susp_masks)
    for k, n in c.most_common(15):
        print(f"  n={n:4d} acc={k[2]:9s} {k[0]} -> {k[1]}")

    print("\n=== EID 1: POWERSHELL RID=1122 PARENT/COMMAND CONTEXT (SAME GUID) ===")
    p_1122 = [e for e in by_eid["10"] if e.system.event_record_id == "1122"]
    if p_1122:
        guid = p_1122[0].event_data.get("SourceProcessGUID", "")
        print("RID 1122 SourceProcessGUID:", guid, "CallTrace:", p_1122[0].event_data.get("CallTrace", "")[:400])
        for e in by_eid["1"]:
            if e.event_data.get("ProcessGuid", "").lower() == guid.lower():
                print("  Matching EID 1:", e.system.event_record_id, e.event_data.get("CommandLine", "")[:300])

    print("\n=== EID 10: ALL DISTINCT LSASS-TARGETING SourceImage PATHS ===")
    lsass_srcs = Counter(e.event_data.get("SourceImage", "") for e in by_eid["10"] if "lsass.exe" in e.event_data.get("TargetImage", "").lower())
    for s, n in lsass_srcs.most_common():
        print(f"  n={n:3d}  {s}")

    print("\n=== EID 10: CHECK CASE SENSITIVITY / PREFIX OF lsass.exe ===")
    for e in by_eid["10"]:
        tgt = e.event_data.get("TargetImage", "")
        if "lsass" in tgt.lower() and not tgt.lower().endswith("\\lsass.exe"):
            print("  ODD LSASS TARGET:", e.system.event_record_id, tgt)
    print("Distinct TargetImage containing 'lsass':", Counter(e.event_data.get("TargetImage", "") for e in by_eid["10"] if "lsass" in e.event_data.get("TargetImage", "").lower()))


if __name__ == "__main__":
    main()
