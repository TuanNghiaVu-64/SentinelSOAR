"""Generate Phase 3.5 machine-readable deliverables from real dataset + logtest output.

Creates (without overwriting any Phase 1-3 artifacts):
- docs/detection_validation_summary.json
- docs/detection_validation_matrix.csv
"""

from __future__ import annotations

import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.config import DEFAULT_DATASET_PATH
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


def build_matrix_rows() -> List[Dict[str, str]]:
    """Curated, evidence-backed Expected vs Actual matrix covering all 12 Event IDs."""
    return [
        {
            "Event ID": "10",
            "Event Pattern": "Routine OS process accessing LSASS with limited rights (0x1400/0x1000/0x100000/0x1000000)",
            "Example Process": r"C:\Windows\system32\svchost.exe (also services.exe, wininit.exe)",
            "Target Process": r"C:\Windows\system32\lsass.exe",
            "Important Fields": "SourceImage, TargetImage, GrantedAccess, CallTrace (lsm.dll/RPCRT4.dll)",
            "Expected Classification": "Informational",
            "Actual Wazuh Rule": "100113",
            "Actual Severity": "3",
            "Assessment": "Correct",
            "Explanation": "103 events classified as routine OS LSASS baseline at level 3 with no T1003.001 tag. Note: emits 103 level-3 records in Alerts if log_alert_level=3.",
        },
        {
            "Event ID": "10",
            "Event Pattern": "Task Manager accessing LSASS with limited rights (0x1000, 0x1400)",
            "Example Process": r"C:\Windows\system32\taskmgr.exe",
            "Target Process": r"C:\Windows\system32\lsass.exe",
            "Important Fields": "SourceImage, TargetImage, GrantedAccess=0x1000/0x1400, CallTrace (taskmgr.exe)",
            "Expected Classification": "Informational",
            "Actual Wazuh Rule": "100112",
            "Actual Severity": "3",
            "Assessment": "Correct",
            "Explanation": "3 events (RID 204847-204849) fall through to parent rule 100112 (level 3) because taskmgr.exe is not in rule 100113's allowlist.",
        },
        {
            "Event ID": "10",
            "Event Pattern": "Windows startup processes opening LSASS with 0x1fffff (boot/subsystem registration)",
            "Example Process": r"C:\Windows\system32\wininit.exe, csrss.exe",
            "Target Process": r"C:\Windows\system32\lsass.exe",
            "Important Fields": "RID 721/722, SystemTime 15:51:15.921Z, CallTrace (basesrv.DLL/CSRSRV.dll)",
            "Expected Classification": "Informational",
            "Actual Wazuh Rule": "100114",
            "Actual Severity": "7",
            "Assessment": "Potential False Positive",
            "Explanation": "2 boot-time OS initialization events occur in the exact millisecond wininit.exe spawns lsass.exe (RID 720), yet trigger medium-severity analyst review (level 7).",
        },
        {
            "Event ID": "10",
            "Event Pattern": "Task Manager accessing LSASS with 0x1410 or 0x1fffff without dbgcore.DLL",
            "Example Process": r"C:\Windows\system32\taskmgr.exe",
            "Target Process": r"C:\Windows\system32\lsass.exe",
            "Important Fields": "RID 204850 (0x1410), RID 205111 (0x1fffff DUI70/DUser UI call trace)",
            "Expected Classification": "Uncertain",
            "Actual Wazuh Rule": "100114",
            "Actual Severity": "7",
            "Assessment": "Needs Review",
            "Explanation": "Occurs seconds before the Task Manager memory dump (RID 205112/205113) while inspecting lsass.exe in the UI; reasonable as level-7 review.",
        },
        {
            "Event ID": "10",
            "Event Pattern": "Task Manager dumping LSASS memory (0x1fffff + dbgcore.DLL CallTrace)",
            "Example Process": r"C:\Windows\system32\taskmgr.exe",
            "Target Process": r"C:\Windows\system32\lsass.exe",
            "Important Fields": "RID 205113, GrantedAccess=0x1fffff, CallTrace contains dbgcore.DLL; followed by EID 11 lsass (2).DMP",
            "Expected Classification": "Detection",
            "Actual Wazuh Rule": "100114",
            "Actual Severity": "7",
            "Assessment": "Potential Miss",
            "Explanation": "Under-classified: corroborated as an actual LSASS dump via dbgcore.DLL and lsass (2).DMP, yet rule 100114 omits MITRE T1003.001 and caps severity at 7.",
        },
        {
            "Event ID": "10",
            "Event Pattern": "Known/renamed dump tools accessing LSASS with 0x1fffff",
            "Example Process": r"procdump64.exe, procdump.exe, Outflank-Dumpert.exe, notprocdump64.exe, notprocdump.exe",
            "Target Process": r"C:\Windows\system32\lsass.exe",
            "Important Fields": "SourceImage, TargetImage, GrantedAccess=0x1fffff, CallTrace (dbgcore.DLL on dump step)",
            "Expected Classification": "Detection",
            "Actual Wazuh Rule": "100115",
            "Actual Severity": "12",
            "Assessment": "Correct",
            "Explanation": "All 11 events (including renamed notprocdump* evasion tests) are detected at level 12 with MITRE T1003.001 because matching does not depend on filename.",
        },
        {
            "Event ID": "10",
            "Event Pattern": "LOLBin rundll32.exe loading comsvcs.dll MiniDump against LSASS",
            "Example Process": r"C:\Windows\System32\rundll32.exe",
            "Target Process": r"C:\Windows\system32\lsass.exe",
            "Important Fields": "RID 5577 (0x1410, comsvcs.dll), RID 5579 (0x1fffff, dbgcore.DLL+comsvcs.dll)",
            "Expected Classification": "Detection",
            "Actual Wazuh Rule": "100115",
            "Actual Severity": "12",
            "Assessment": "Correct",
            "Explanation": "Both events detected at level 12 with MITRE T1003.001; corroborated by EID 1 RID 5535 and EID 11 lsass-comsvcs.dmp.",
        },
        {
            "Event ID": "10",
            "Event Pattern": "Temporary WCE service binary repeatedly opening LSASS with 0x1fffff",
            "Example Process": r"C:\Users\ADMINI~1\AppData\Local\Temp\644c305e-30f4-470b-b616-d924c3206d1d.exe",
            "Target Process": r"C:\Windows\system32\lsass.exe",
            "Important Fields": "38 events, GrantedAccess=0x1fffff, SourceProcessGUID matches WCESERVICE EID 1 RID 5147",
            "Expected Classification": "Detection",
            "Actual Wazuh Rule": "100115",
            "Actual Severity": "12",
            "Assessment": "Correct",
            "Explanation": "Accurately detected as suspicious (level 12, T1003.001), though 38 alerts plus 37 EID 8 alerts produce 75 alerts for one tool run (correlation needed in SOAR).",
        },
        {
            "Event ID": "10",
            "Event Pattern": "PowerShell accessing LSASS with 0x1410 via .NET JIT shortly after boot",
            "Example Process": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "Target Process": r"C:\Windows\system32\lsass.exe",
            "Important Fields": "RID 1122, SystemTime 15:51:16.104Z, GrantedAccess=0x1410, CallTrace has System.ni.dll + UNKNOWN()",
            "Expected Classification": "Uncertain",
            "Actual Wazuh Rule": "100115",
            "Actual Severity": "12",
            "Assessment": "Potential False Positive",
            "Explanation": "No dbgcore/comsvcs in CallTrace and occurs before Atomic Red Team execution begins (RID 3788+); high-severity T1003.001 may be a false positive from routine .NET process inspection.",
        },
        {
            "Event ID": "10",
            "Event Pattern": "Non-LSASS ProcessAccess (system noise & Splunk/console activity)",
            "Example Process": r"svchost.exe, csrss.exe, conhost.exe, splunkd.exe, lsass.exe (source)",
            "Target Process": r"sysmon64.exe, cmd.exe, powershell.exe, svchost.exe, services.exe, etc.",
            "Important Fields": "6,746 events (includes 1,440 with 0x1fffff/0x1410/0x40 on non-LSASS targets)",
            "Expected Classification": "Contextual",
            "Actual Wazuh Rule": "100110",
            "Actual Severity": "0",
            "Assessment": "Correct",
            "Explanation": "Properly suppressed at level 0 for T1003.001 scope so routine ProcessAccess does not flood alerts. Note: non-LSASS injection targets are out of scope of current rules.",
        },
        {
            "Event ID": "10",
            "Event Pattern": "Credential-dump tool binaries accessing non-LSASS helper processes",
            "Example Process": r"procdump.exe -> procdump64.exe, wce.exe -> 644c305e.exe, notprocdump.exe -> notprocdump64.exe",
            "Target Process": "Helper child executables / Temp binaries",
            "Important Fields": "4 events with GrantedAccess=0x1fffff from AtomicRedTeam paths",
            "Expected Classification": "Contextual",
            "Actual Wazuh Rule": "100110",
            "Actual Severity": "0",
            "Assessment": "Needs Review",
            "Explanation": "Parent-helper access is secondary to LSASS access (already caught by 100115), though non-LSASS access from C:\\AtomicRedTeam or C:\\Users\\Public is not surfaced.",
        },
        {
            "Event ID": "8",
            "Event Pattern": "CreateRemoteThread into LSASS from Temp executable with unbacked start address",
            "Example Process": r"C:\Users\ADMINI~1\AppData\Local\Temp\644c305e-30f4-470b-b616-d924c3206d1d.exe",
            "Target Process": r"C:\Windows\System32\lsass.exe",
            "Important Fields": "37 events, StartModule='-', StartFunction='-', StartAddress=0x00000161B50D082C",
            "Expected Classification": "Detection",
            "Actual Wazuh Rule": "100122",
            "Actual Severity": "12",
            "Assessment": "Correct",
            "Explanation": "All 37 events detected at level 12 with T1003.001 and T1055. Correlated by SourceProcessGUID with WCESERVICE EID 1 RID 5147 and 38 EID 10 events.",
        },
        {
            "Event ID": "1",
            "Event Pattern": "Credential dumping command lines (mimikatz, pypykatz, comsvcs MiniDump, procdump, notprocdump, wce, Dumpert)",
            "Example Process": "cmd.exe, powershell.exe, rundll32.exe, mimikatz.exe, procdump.exe, wce.exe, Outflank-Dumpert.exe",
            "Target Process": "N/A",
            "Important Fields": "Image, CommandLine, ParentImage, Hashes (e.g., RID 5535, 5581, 5608, 5392, 5118, 5561, 180223)",
            "Expected Classification": "Detection",
            "Actual Wazuh Rule": "100100",
            "Actual Severity": "0",
            "Assessment": "Potential Miss",
            "Explanation": "No EID 1 rules exist yet. Offline Mimikatz dump parsing (RID 5581) and pypykatz invocation (RID 5608) generate ZERO LSASS EID 10 events, so they are completely missed.",
        },
        {
            "Event ID": "1",
            "Event Pattern": "Encoded PowerShell & multiline download cradles (4 multiline events)",
            "Example Process": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "Target Process": "N/A",
            "Important Fields": "55 -EncodedCommand events; 4 multiline IWR/Expand-Archive commands (RID 4263, 4318, 4380, 4437)",
            "Expected Classification": "Uncertain",
            "Actual Wazuh Rule": "100100",
            "Actual Severity": "0",
            "Assessment": "Needs Review",
            "Explanation": "Parsed cleanly (zero multiline errors), but zero rule coverage. Many -EncodedCommand events are Attack Range automation/bootstrap wrappers.",
        },
        {
            "Event ID": "1",
            "Event Pattern": "Suspicious C2 agent masquerading as splunkd.exe in C:\\Users\\Public",
            "Example Process": r"C:\Users\Public\splunkd.exe",
            "Target Process": "N/A",
            "Important Fields": "RID 1141, CommandLine='-socket 10.0.1.12:7010 -http http://10.0.1.12:8888 -contact tcp'",
            "Expected Classification": "Detection",
            "Actual Wazuh Rule": "100100",
            "Actual Severity": "0",
            "Assessment": "Potential Miss",
            "Explanation": "Background Attack Range/Caldera Sandcat agent unrelated to T1003.001, yet genuinely suspicious masquerading binary executing from C:\\Users\\Public with no alert.",
        },
        {
            "Event ID": "1",
            "Event Pattern": "Routine OS / Splunk Universal Forwarder process creation",
            "Example Process": r"splunkd.exe (Program Files), btool.exe, chcp.com, csc.exe, whoami.exe, hostname.exe",
            "Target Process": "N/A",
            "Important Fields": "Image, ParentImage, CommandLine",
            "Expected Classification": "Contextual",
            "Actual Wazuh Rule": "100100",
            "Actual Severity": "0",
            "Assessment": "Correct",
            "Explanation": "Correctly left non-alerting (level 0) as baseline telemetry.",
        },
        {
            "Event ID": "11",
            "Event Pattern": "LSASS memory dump files created (.dmp/.DMP)",
            "Example Process": "procdump64.exe, notprocdump64.exe, rundll32.exe, Outflank-Dumpert.exe, taskmgr.exe",
            "Target Process": "lsass_dump.dmp, lsass-comsvcs.dmp, dumpert.dmp, lsass (2).DMP",
            "Important Fields": "Image, TargetFilename (6 dump files: RID 5434, 5575, 5578, 180194, 180244, 205112)",
            "Expected Classification": "Detection",
            "Actual Wazuh Rule": "100100",
            "Actual Severity": "0",
            "Assessment": "Potential Miss",
            "Explanation": "Direct corroborating artifact of successful LSASS memory dumps, currently unclassified at level 0.",
        },
        {
            "Event ID": "11",
            "Event Pattern": "Executable drops in Public/Temp & Atomic Red Team scripts (376 other files)",
            "Example Process": "powershell.exe, wce.exe, wmiprvse.exe",
            "Target Process": r"C:\Users\Public\sandcat.exe, splunkd.exe, 644c305e...exe, __PSScriptPolicyTest_*.ps1",
            "Important Fields": "Image, TargetFilename",
            "Expected Classification": "Contextual",
            "Actual Wazuh Rule": "100100",
            "Actual Severity": "0",
            "Assessment": "Needs Review",
            "Explanation": "Most of the 382 EID 11 events are benign script/DLL/temp noise, but drops into C:\\Users\\Public or Temp executables (e.g., RID 1019, 1140, 5131) merit low/medium rules.",
        },
        {
            "Event ID": "13",
            "Event Pattern": "WCESERVICE ImagePath and ProcDump EulaAccepted registry writes",
            "Example Process": "services.exe, procdump64.exe, procdump.exe, notprocdump64.exe, notprocdump.exe",
            "Target Process": r"HKLM\...\Services\WCESERVICE\ImagePath; HKU\...\Sysinternals\ProcDump\EulaAccepted",
            "Important Fields": "RID 5145/5146/5346 (WCESERVICE), RID 5416/5432/180181/180192/180231/180242 (EulaAccepted)",
            "Expected Classification": "Detection",
            "Actual Wazuh Rule": "100100",
            "Actual Severity": "0",
            "Assessment": "Potential Miss",
            "Explanation": "Strong corroborating persistence/tool-execution artifacts currently unclassified at level 0 (remaining ~50 EID 13 events are benign W32Time/NetworkList noise).",
        },
        {
            "Event ID": "12",
            "Event Pattern": "WMIADAP performance counter registry cleanup (DeleteValue/DeleteKey)",
            "Example Process": r"\\?\C:\Windows\system32\wbem\WMIADAP.EXE",
            "Target Process": r"HKLM\...\Perflib\Updating, WmiApRpl\Performance\*, WDM\DREDGE",
            "Important Fields": "8 events, EventType, TargetObject",
            "Expected Classification": "Contextual",
            "Actual Wazuh Rule": "100100",
            "Actual Severity": "0",
            "Assessment": "Correct",
            "Explanation": "Routine Windows performance-counter maintenance; no alert needed.",
        },
        {
            "Event ID": "3",
            "Event Pattern": "Outbound PowerShell HTTPS downloads & C:\\Users\\Public\\splunkd.exe TCP 7010",
            "Example Process": r"powershell.exe (30 events), C:\Users\Public\splunkd.exe (1 event)",
            "Target Process": "10.0.1.12:7010; github.com/azure/akamai IPs:443; 10.0.1.14:389",
            "Important Fields": "Image, Protocol, DestinationIp, DestinationPort, DestinationHostname",
            "Expected Classification": "Contextual",
            "Actual Wazuh Rule": "100100",
            "Actual Severity": "0",
            "Assessment": "Needs Review",
            "Explanation": "Mostly staging downloads (github/Sysinternals) and local LDAP; however TCP 7010 from C:\\Users\\Public\\splunkd.exe is suspicious C2-like traffic currently unalerted.",
        },
        {
            "Event ID": "22",
            "Event Pattern": "Active Directory SRV/internal lookups & tool-download domains",
            "Example Process": "lsass.exe, svchost.exe, dns.exe, powershell.exe, streamfwd.exe",
            "Target Process": "attackrange.local, github.com, www.ampliasecurity.com, download.sysinternals.com",
            "Important Fields": "100 events (11 with QueryResults='-' due to timeout/NXDOMAIN status 1460/9003/9501/9560)",
            "Expected Classification": "Contextual",
            "Actual Wazuh Rule": "100100",
            "Actual Severity": "0",
            "Assessment": "Correct",
            "Explanation": "Valuable enrichment/context for threat hunting; not standalone credential-dumping alerts.",
        },
        {
            "Event ID": "6",
            "Event Pattern": "Signed AWS Xen paravirtualization drivers & Splunk npf.sys load",
            "Example Process": "Kernel driver load (Signed=true, SignatureStatus=Valid)",
            "Target Process": r"xenvbd.sys, xencrsh.sys, xennet.sys, xeniface.sys, xenvif.sys, npf.sys",
            "Important Fields": "8 events, ImageLoaded, Signed, Signature, SignatureStatus",
            "Expected Classification": "Informational",
            "Actual Wazuh Rule": "100100",
            "Actual Severity": "0",
            "Assessment": "Correct",
            "Explanation": "All 8 drivers are validly signed AWS/Riverbed infrastructure drivers; no alert required.",
        },
        {
            "Event ID": "4",
            "Event Pattern": "Sysmon service Started (v12.01, SchemaVersion 4.40)",
            "Example Process": "Sysmon service",
            "Target Process": "N/A",
            "Important Fields": "2 events (RID 2, 697), State='Started'",
            "Expected Classification": "Informational",
            "Actual Wazuh Rule": "100100",
            "Actual Severity": "0",
            "Assessment": "Correct",
            "Explanation": "Normal Sysmon startup records; would only merit alerts on Stopped/disabled state.",
        },
        {
            "Event ID": "5",
            "Event Pattern": "Termination of temporary WCE service executable (644c305e...exe)",
            "Example Process": r"C:\Users\ADMINI~1\AppData\Local\Temp\644c305e-30f4-470b-b616-d924c3206d1d.exe",
            "Target Process": "N/A",
            "Important Fields": "2 events (RID 5347 PID 4252, RID 5348 PID 1072)",
            "Expected Classification": "Contextual",
            "Actual Wazuh Rule": "100100",
            "Actual Severity": "0",
            "Assessment": "Correct",
            "Explanation": "Useful lifecycle context closing the WCE service execution timeline; not a standalone detection trigger.",
        },
        {
            "Event ID": "16",
            "Event Pattern": "Sysmon configuration loaded (AttackRangeSysmon.xml)",
            "Example Process": "Sysmon service",
            "Target Process": r"c:\Program Files\ansible\AttackRangeSysmon.xml",
            "Important Fields": "1 event (RID 1), Configuration, ConfigurationFileHash",
            "Expected Classification": "Informational",
            "Actual Wazuh Rule": "100100",
            "Actual Severity": "0",
            "Assessment": "Correct",
            "Explanation": "Expected initial lab sensor configuration event; safe to keep informational.",
        },
    ]


def main() -> None:
    logtest_raw_path = PROJECT_ROOT / "staging" / "phase3_5_logtest_all_summary.json"
    logtest_data = json.loads(logtest_raw_path.read_text(encoding="utf-8"))

    res = parse_xml_log_file(DEFAULT_DATASET_PATH)
    by_eid: Dict[str, List[Any]] = defaultdict(list)
    for ev in res.events:
        by_eid[ev.system.event_id or "MISSING"].append(ev)

    field_coverage: Dict[str, Any] = {}
    for eid, evs in sorted(by_eid.items(), key=lambda x: int(x[0]) if x[0].isdigit() else 999):
        expected = EXPECTED_FIELDS_BY_EID.get(eid, [])
        stats = {}
        for k in expected:
            present = sum(1 for e in evs if k in e.event_data)
            non_dash = sum(1 for e in evs if e.event_data.get(k, "") not in ("", "-"))
            dash = sum(1 for e in evs if e.event_data.get(k) == "-")
            empty = sum(1 for e in evs if k in e.event_data and e.event_data.get(k) == "")
            stats[k] = {
                "present": present,
                "expected": len(evs),
                "non_empty_non_dash": non_dash,
                "dash": dash,
                "empty": empty,
            }
        field_coverage[eid] = {"event_count": len(evs), "key_fields": stats}

    # Check duplicate XML fingerprints and (Computer, EventRecordID)
    fp_dups = sum(1 for c in Counter(e.record_fingerprint for e in res.events).values() if c > 1)
    rid_dups = sum(1 for c in Counter((e.system.computer, e.system.event_record_id) for e in res.events).values() if c > 1)

    rule_counts = logtest_data["rule_counts"]
    alert_total = sum(x["count"] for x in rule_counts if x["alert_generated"])
    suppressed_total = sum(x["count"] for x in rule_counts if not x["alert_generated"])

    summary = {
        "audit_phase": "3.5",
        "audit_mode": "offline_read_only",
        "dataset_path": str(DEFAULT_DATASET_PATH),
        "dataset_total_events": len(res.events),
        "total_raw_lines": res.total_lines,
        "parsed_count": len(res.events),
        "failed_count": len(res.malformed),
        "single_line_events": len(res.single_line_events),
        "multiline_events": len(res.multiline_events),
        "duplicate_xml_fingerprints": fp_dups,
        "duplicate_computer_record_ids": rid_dups,
        "computers": dict(Counter(e.system.computer for e in res.events).most_common()),
        "event_id_counts": dict(
            sorted(
                Counter(e.system.event_id or "MISSING" for e in res.events).items(),
                key=lambda x: int(x[0]) if x[0].isdigit() else 999,
            )
        ),
        "field_coverage": field_coverage,
        "rule_coverage": {
            "method": "wazuh-logtest v4.14.9 (all 7,960 events evaluated offline in 500-event chunks)",
            "elapsed_seconds": logtest_data["elapsed_seconds"],
            "decoder_counts": logtest_data["decoder_counts"],
            "non_custom_rule_matches": logtest_data["non_custom_rule_matches_count"],
            "rule_counts": rule_counts,
            "eid_rule_matrix": logtest_data["eid_rule_matrix"],
        },
        "classification_totals": {
            "alerts_generated_level_ge_3": alert_total,
            "high_severity_detections_level_12": sum(
                x["count"] for x in rule_counts if x["level"] == 12
            ),
            "medium_review_alerts_level_7": sum(
                x["count"] for x in rule_counts if x["level"] == 7
            ),
            "low_informational_alerts_level_3": sum(
                x["count"] for x in rule_counts if x["level"] == 3
            ),
            "suppressed_level_0": suppressed_total,
            "non_lsass_eid10_suppressed_level_0": 6746,
            "other_event_ids_unclassified_level_0": 1014,
            "note_live_verified_count": 3,
            "note_level_0": "Level-0 events include both routine/contextual telemetry and unalerted suspicious EID 1/3/11/13 events listed under potential_missed_detection_findings.",
        },
        "uncertain_findings": [
            {
                "event_id": "10",
                "record_id": "1122",
                "computer": "win-dc-807.attackrange.local",
                "rule_fired": "100115 (level 12, T1003.001)",
                "reason": "powershell.exe accessed lsass.exe with 0x1410 at boot time via System.ni.dll + UNKNOWN() (no dbgcore/comsvcs, before Atomic Red Team execution).",
            },
            {
                "event_id": "10",
                "record_id": "204850, 205111",
                "computer": "win-dc-262.attackrange.local",
                "rule_fired": "100114 (level 7)",
                "reason": "taskmgr.exe UI access immediately preceding Task Manager dump (RID 205113).",
            },
            {
                "event_id": "1",
                "record_id": "55 events (-EncodedCommand)",
                "computer": "win-dc-807.attackrange.local",
                "rule_fired": "100100 (level 0)",
                "reason": "Not decoded in this audit; mix of Attack Range automation and Atomic Red Team wrappers.",
            },
        ],
        "potential_false_positive_findings": [
            {
                "rule_id": "100114",
                "level": 7,
                "count": 2,
                "record_ids": ["721", "722"],
                "detail": "wininit.exe and csrss.exe accessing lsass.exe with 0x1fffff during OS process creation at boot (same millisecond as EID 1 RID 720).",
            },
            {
                "rule_id": "100115",
                "level": 12,
                "count": 1,
                "record_ids": ["1122"],
                "detail": "powershell.exe accessing lsass.exe with 0x1410 via .NET JIT shortly after boot without dbgcore/comsvcs markers.",
            },
            {
                "rule_id": "100113",
                "level": 3,
                "count": 103,
                "record_ids": ["924 (sample)"],
                "detail": "Routine OS LSASS access (svchost/services/wininit) generates 103 level-3 alert records when manager log_alert_level=3; noisy for dashboards unless filtered or lowered.",
            },
        ],
        "potential_missed_detection_findings": [
            {
                "event_id": "10",
                "rule_id": "100114 (under-classified)",
                "count": 1,
                "record_ids": ["205113"],
                "detail": "taskmgr.exe LSASS memory dump (0x1fffff + dbgcore.DLL CallTrace + lsass (2).DMP) only raises level 7 with no MITRE T1003.001 tag.",
            },
            {
                "event_id": "1",
                "rule_id": "100100 (level 0)",
                "count": 1,
                "record_ids": ["5581"],
                "detail": "mimikatz.exe offline minidump credential extraction (sekurlsa::minidump + logonpasswords) does not trigger EID 10 LSASS access.",
            },
            {
                "event_id": "1",
                "rule_id": "100100 (level 0)",
                "count": 1,
                "record_ids": ["5608"],
                "detail": "pypykatz live lsa execution appears in EID 1 only (no matching EID 10 event captured).",
            },
            {
                "event_id": "1",
                "rule_id": "100100 (level 0)",
                "count": 9,
                "record_ids": ["5118", "5392", "5419", "5535", "5561", "180173", "180184", "180223", "180234"],
                "detail": "Direct credential-dumping command lines (wce, procdump, notprocdump, rundll32 comsvcs MiniDump, Outflank-Dumpert) have no EID 1 rule coverage.",
            },
            {
                "event_id": "11",
                "rule_id": "100100 (level 0)",
                "count": 6,
                "record_ids": ["5434", "5575", "5578", "180194", "180244", "205112"],
                "detail": "LSASS memory dump files created (.dmp/.DMP) have no EID 11 alert rule.",
            },
            {
                "event_id": "13",
                "rule_id": "100100 (level 0)",
                "count": 7,
                "record_ids": ["5146", "5416", "5432", "180181", "180192", "180231", "180242"],
                "detail": "WCESERVICE ImagePath in AppData\\Temp and ProcDump EulaAccepted registry writes have no EID 13 rule coverage.",
            },
            {
                "event_id": "1 / 3 / 11",
                "rule_id": "100100 (level 0)",
                "count": 4,
                "record_ids": ["1019", "1140", "1141", "EID3:10.0.1.12:7010"],
                "detail": "Masquerading C2 binary C:\\Users\\Public\\splunkd.exe (and sandcat.exe) unrelated to T1003.001 has no alert coverage.",
            },
        ],
        "final_readiness_status": "READY AFTER REQUIRED FIXES",
        "lsass_eid10_outcomes": logtest_data["lsass_eid10_outcomes"],
        "eid8_outcomes": logtest_data["eid8_outcomes"],
    }

    out_json = PROJECT_ROOT / "docs" / "detection_validation_summary.json"
    out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    rows = build_matrix_rows()
    out_csv = PROJECT_ROOT / "docs" / "detection_validation_matrix.csv"
    fieldnames = [
        "Event ID",
        "Event Pattern",
        "Example Process",
        "Target Process",
        "Important Fields",
        "Expected Classification",
        "Actual Wazuh Rule",
        "Actual Severity",
        "Assessment",
        "Explanation",
    ]
    with out_csv.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Wrote {out_json} ({out_json.stat().st_size} bytes)")
    print(f"Wrote {out_csv} ({len(rows)} rows, {out_csv.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
