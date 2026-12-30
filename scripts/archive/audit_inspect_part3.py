"""Detailed offline inspection of attack-relevant events and LSASS CallTraces."""

from __future__ import annotations

import sys
from collections import Counter, defaultdict
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.config import DEFAULT_DATASET_PATH
from wazuh_soar.normalizer import is_lsass_target_event
from wazuh_soar.parser import parse_xml_log_file


def main() -> None:
    res = parse_xml_log_file(DEFAULT_DATASET_PATH)
    by_eid = defaultdict(list)
    for e in res.events:
        by_eid[e.system.event_id].append(e)

    print("=== LSASS EID 10 INTERESTING CALLTRACES ===")
    for e in by_eid["10"]:
        if not is_lsass_target_event(e):
            continue
        src = e.event_data.get("SourceImage", "")
        acc = e.event_data.get("GrantedAccess", "")
        if "svchost.exe" in src.lower() or "644c305e" in src.lower():
            continue
        print(
            f"  RID={e.system.event_record_id} comp={e.system.computer} ts={e.system.time_created} "
            f"src={src} acc={acc}\n    CT={e.event_data.get('CallTrace', '')[:300]}"
        )

    print("\n=== EID 1: DISTINCT ATTACK/TOOL/CREDUMP PATTERNS ===")
    for e in by_eid["1"]:
        img = e.event_data.get("Image", "")
        cmd = e.event_data.get("CommandLine", "").replace("\r", "").replace("\n", "\\n")
        pimg = e.event_data.get("ParentImage", "")
        low = (img + " " + cmd).lower()
        if any(
            k in low
            for k in (
                "procdump", "dumpert", "wce", "comsvcs", "minidump", "mimikatz",
                "pypykatz", "t1003", "lsass", "rundll32", "taskmgr", "644c305e",
                "atomicredteam", "invoke-atomic", "secretsdump", "nanodump",
                "splunkd.exe", "c:\\users\\public",
            )
        ):
            # Skip repetitive Splunk Universal Forwarder internal runs
            if "program files\\splunkuniversalforwarder" in img.lower():
                continue
            print(
                f"  RID={e.system.event_record_id:6s} comp={e.system.computer} | "
                f"{pimg} -> {img} | cmd={cmd[:240]}"
            )

    print("\n=== EID 1: ALL ENCODEDCOMMAND SUMMARY ===")
    enc = [e for e in by_eid["1"] if "encodedcommand" in e.event_data.get("CommandLine", "").lower()]
    print(f"Total EID 1 with -EncodedCommand: {len(enc)}")

    print("\n=== EID 1: MULTILINE EVENTS ===")
    for e in res.multiline_events:
        cmd = e.event_data.get("CommandLine", "").replace("\r", "").replace("\n", " | ")
        print(f"  RID={e.system.event_record_id} lines={e.start_line}-{e.end_line} img={e.event_data.get('Image')} cmd={cmd[:220]}")

    print("\n=== EID 11: NOTABLE FILE CREATIONS ===")
    f_c = Counter()
    for e in by_eid["11"]:
        img = e.event_data.get("Image", "")
        fn = e.event_data.get("TargetFilename", "")
        low = (img + " " + fn).lower()
        if any(k in low for k in (".dmp", "lsass", "dumpert", "procdump", "wce", "mimikatz", "pypykatz", "atomicredteam", "644c305e", ".exe", ".zip")):
            f_c[(e.system.computer, img, fn)] += 1
    for k, c in f_c.most_common(60):
        print(f"  n={c:2d} comp={k[0]} | {k[1]} -> {k[2]}")

    print("\n=== EID 3: ALL NETWORK CONNECTIONS ===")
    net_c = Counter(
        (
            e.system.computer,
            e.event_data.get("Image", ""),
            e.event_data.get("Protocol", ""),
            e.event_data.get("DestinationIp", ""),
            e.event_data.get("DestinationPort", ""),
            e.event_data.get("DestinationHostname", ""),
        )
        for e in by_eid["3"]
    )
    for k, c in net_c.most_common():
        print(f"  n={c:2d} comp={k[0]} | {k[1]} -> {k[2]}://{k[3]}:{k[4]} ({k[5]})")

    print("\n=== EID 22: ALL DNS QUERIES ===")
    dns_c = Counter(
        (
            e.system.computer,
            e.event_data.get("Image", ""),
            e.event_data.get("QueryName", ""),
            e.event_data.get("QueryStatus", ""),
        )
        for e in by_eid["22"]
    )
    for k, c in dns_c.most_common():
        print(f"  n={c:2d} comp={k[0]} | {k[1]} -> {k[2]} (status={k[3]})")

    print("\n=== EID 6: ALL DRIVER LOADS ===")
    for e in by_eid["6"]:
        print(
            f"  RID={e.system.event_record_id} comp={e.system.computer} | "
            f"{e.event_data.get('ImageLoaded')} | signed={e.event_data.get('Signed')} "
            f"sig={e.event_data.get('Signature')} status={e.event_data.get('SignatureStatus')}"
        )

    print("\n=== EID 12: ALL REGISTRY OBJECT EVENTS ===")
    for e in by_eid["12"]:
        print(
            f"  RID={e.system.event_record_id} comp={e.system.computer} | "
            f"{e.event_data.get('EventType')} | {e.event_data.get('Image')} -> {e.event_data.get('TargetObject')}"
        )

    print("\n=== EID 13: ALL SECURITY/SERVICE/ATOMIC REGISTRY EVENTS ===")
    for e in by_eid["13"]:
        tgt = e.event_data.get("TargetObject", "")
        img = e.event_data.get("Image", "")
        det = e.event_data.get("Details", "")
        if any(k in (tgt + " " + img + " " + det).lower() for k in ("wce", "lsa", "procdump", "sysinternals", "atomic", "644c305e", "wdigest", "credential")):
            print(f"  RID={e.system.event_record_id} comp={e.system.computer} | {img} -> {tgt} = {det}")


if __name__ == "__main__":
    main()
