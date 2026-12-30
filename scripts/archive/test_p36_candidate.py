"""Offline Phase 3.6 regression harness using an ephemeral, air-gapped Wazuh 4.14.9 sandbox.

Guarantees:
- NEVER touches `single-node-wazuh.manager-1`, live rules, agent config, or SQLite DB.
- Spawns a temporary `--rm --network none` container running only `wazuh-analysisd`
  with `phase3_6_rules_candidate.xml` mounted read-only, then destroys it cleanly.
- Evaluates ALL 7,960 events from `windows-sysmon.log` through `wazuh-logtest`.
- Verifies all Phase 3.6 acceptance checks and outputs:
    * docs/phase3_6_detection_comparison.json
    * docs/phase3_6_regression_matrix.csv
"""

from __future__ import annotations

import csv
import json
import re
import subprocess
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.config import DEFAULT_DATASET_PATH
from wazuh_soar.normalizer import is_lsass_target_event, to_wazuh_json
from wazuh_soar.parser import parse_xml_log_file

CANDIDATE_XML = PROJECT_ROOT / "wazuh" / "rules" / "phase3_6_rules_candidate.xml"
PHASE35_SUMMARY = PROJECT_ROOT / "staging" / "phase3_5_logtest_all_summary.json"
SANDBOX_NAME = "p36-logtest-sandbox"

_DECODER_RE = re.compile(r"^\s*name:\s*'([^']*)'")
_RULE_ID_RE = re.compile(r"^\s*id:\s*'([^']*)'")
_RULE_LVL_RE = re.compile(r"^\s*level:\s*'([^']*)'")
_RULE_DESC_RE = re.compile(r"^\s*description:\s*'(.*)'\s*$")
_MITRE_RE = re.compile(r"^\s*mitre\.id:\s*'(\[.*\])'")


def parse_logtest_output(raw_text: str) -> List[Dict[str, Any]]:
    blocks = raw_text.split("**Phase 1: Completed pre-decoding.")
    results: List[Dict[str, Any]] = []
    for block in blocks[1:]:
        decoder = rule_id = desc = mitre_ids = None
        level: Optional[int] = None
        alert_generated = "**Alert to be generated." in block
        phase = 1
        for line in block.splitlines():
            if "**Phase 2:" in line:
                phase = 2
                continue
            if "**Phase 3:" in line:
                phase = 3
                continue
            if phase == 2 and decoder is None:
                m = _DECODER_RE.match(line)
                if m:
                    decoder = m.group(1)
            elif phase == 3:
                if rule_id is None and (m := _RULE_ID_RE.match(line)):
                    rule_id = m.group(1)
                if level is None and (m := _RULE_LVL_RE.match(line)):
                    level = int(m.group(1))
                if desc is None and (m := _RULE_DESC_RE.match(line)):
                    desc = m.group(1)
                if mitre_ids is None and (m := _MITRE_RE.match(line)):
                    mitre_ids = m.group(1)
        results.append(
            {
                "decoder": decoder,
                "rule_id": rule_id,
                "level": level,
                "description": desc,
                "mitre_ids": mitre_ids,
                "alert_generated": alert_generated,
            }
        )
    return results


def start_sandbox() -> None:
    subprocess.run(["docker", "rm", "-f", SANDBOX_NAME], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    boot_cmd = (
        "cp -rn /var/ossec/data_tmp/exclusion/var/ossec/* /var/ossec/ 2>/dev/null || true; "
        "chmod 640 /var/ossec/etc/internal_options.conf && chown root:wazuh /var/ossec/etc/internal_options.conf; "
        "cp /tmp/candidate.xml /var/ossec/etc/rules/local_sysmon_replay_rules.xml && "
        "chown root:wazuh /var/ossec/etc/rules/local_sysmon_replay_rules.xml && "
        "chmod 660 /var/ossec/etc/rules/local_sysmon_replay_rules.xml && "
        "mkdir -p /var/ossec/queue/sockets /var/ossec/logs/alerts && "
        "chown -R wazuh:wazuh /var/ossec/queue /var/ossec/logs && "
        "/var/ossec/bin/wazuh-analysisd -t && "
        "exec /var/ossec/bin/wazuh-analysisd -f"
    )
    proc = subprocess.run(
        [
            "docker", "run", "-d", "--rm", "--network", "none",
            "--name", SANDBOX_NAME,
            "--entrypoint", "sh",
            "-v", f"{CANDIDATE_XML}:/tmp/candidate.xml:ro",
            "wazuh/wazuh-manager:4.14.9",
            "-c", boot_cmd,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    print(f"Started air-gapped sandbox container: {proc.stdout.decode().strip()[:12]}")

    # Wait until logtest socket responds cleanly (up to 30s)
    for _ in range(30):
        probe = subprocess.run(
            ["docker", "exec", "-i", SANDBOX_NAME, "/var/ossec/bin/wazuh-logtest"],
            input=b"hello\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if probe.returncode == 0 and b"**Phase 1:" in probe.stderr:
            print("Sandbox wazuh-analysisd + logtest socket READY.")
            return
        check_alive = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", SANDBOX_NAME],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if check_alive.returncode != 0:
            raise RuntimeError("Sandbox container exited prematurely during startup!")
        time.sleep(1)
    logs = subprocess.run(["docker", "logs", SANDBOX_NAME], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    raise RuntimeError(
        f"Timed out waiting for sandbox logtest socket:\n{logs.stdout.decode('utf-8','replace')}\n{logs.stderr.decode('utf-8','replace')}"
    )


def run_logtest_batch(lines: List[str]) -> List[Dict[str, Any]]:
    payload = ("\n".join(lines) + "\n").encode("utf-8")
    proc = subprocess.run(
        ["docker", "exec", "-i", SANDBOX_NAME, "/var/ossec/bin/wazuh-logtest"],
        input=payload,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"wazuh-logtest failed (exit {proc.returncode}): {proc.stderr.decode('utf-8','replace')[:500]}"
        )
    out_text = proc.stderr.decode("utf-8", errors="replace")
    parsed = parse_logtest_output(out_text)
    if len(parsed) != len(lines):
        raise RuntimeError(f"Output mismatch: sent {len(lines)}, parsed {len(parsed)}")
    return parsed


def stop_sandbox() -> None:
    subprocess.run(["docker", "rm", "-f", SANDBOX_NAME], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print("Destroyed air-gapped sandbox container.")


def main() -> None:
    t0 = time.time()
    p35 = json.loads(PHASE35_SUMMARY.read_text(encoding="utf-8"))
    parse_res = parse_xml_log_file(DEFAULT_DATASET_PATH)
    events = parse_res.events
    json_lines = [json.dumps(to_wazuh_json(ev), ensure_ascii=False) for ev in events]

    # Also build synthetic regression cases for edge cases (unusual csrss/wininit CallTrace, PowerShell 0x1fffff / dbgcore)
    synthetic_cases = [
        (
            "SYN-CSRSS-SUSP",
            "csrss.exe LSASS 0x1fffff with dbgcore.dll (must escalate to 100117 lvl 12)",
            {
                "win": {
                    "system": {"channel": "Microsoft-Windows-Sysmon/Operational", "providerName": "Microsoft-Windows-Sysmon", "eventID": "10", "computer": "lab-host"},
                    "eventdata": {
                        "sourceImage": r"C:\Windows\system32\csrss.exe",
                        "targetImage": r"C:\Windows\system32\lsass.exe",
                        "grantedAccess": "0x1fffff",
                        "callTrace": r"C:\Windows\SYSTEM32\ntdll.dll+1|C:\Windows\SYSTEM32\dbgcore.DLL+2",
                    },
                }
            },
            "100117",
            12,
        ),
        (
            "SYN-WININIT-UNKNOWN",
            "wininit.exe LSASS 0x1fffff with UNKNOWN() frame (must stay lvl 7 review 100114, NOT lowered to 100118)",
            {
                "win": {
                    "system": {"channel": "Microsoft-Windows-Sysmon/Operational", "providerName": "Microsoft-Windows-Sysmon", "eventID": "10", "computer": "lab-host"},
                    "eventdata": {
                        "sourceImage": r"C:\Windows\system32\wininit.exe",
                        "targetImage": r"C:\Windows\system32\lsass.exe",
                        "grantedAccess": "0x1fffff",
                        "callTrace": r"C:\Windows\SYSTEM32\ntdll.dll+1|UNKNOWN(00007FF812345678)",
                    },
                }
            },
            "100114",
            7,
        ),
        (
            "SYN-PS-ALLACCESS",
            "powershell.exe LSASS 0x1fffff (must stay lvl 12 rule 100115)",
            {
                "win": {
                    "system": {"channel": "Microsoft-Windows-Sysmon/Operational", "providerName": "Microsoft-Windows-Sysmon", "eventID": "10", "computer": "lab-host"},
                    "eventdata": {
                        "sourceImage": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                        "targetImage": r"C:\Windows\system32\lsass.exe",
                        "grantedAccess": "0x1fffff",
                        "callTrace": r"C:\Windows\SYSTEM32\ntdll.dll+1",
                    },
                }
            },
            "100115",
            12,
        ),
        (
            "SYN-PS-COMSVCS",
            "powershell.exe LSASS 0x1410 with comsvcs.dll (must stay lvl 12 rule 100115)",
            {
                "win": {
                    "system": {"channel": "Microsoft-Windows-Sysmon/Operational", "providerName": "Microsoft-Windows-Sysmon", "eventID": "10", "computer": "lab-host"},
                    "eventdata": {
                        "sourceImage": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                        "targetImage": r"C:\Windows\system32\lsass.exe",
                        "grantedAccess": "0x1410",
                        "callTrace": r"C:\Windows\SYSTEM32\ntdll.dll+1|C:\windows\System32\comsvcs.dll+39c0f",
                    },
                }
            },
            "100115",
            12,
        ),
        (
            "SYN-PS-ORDINARY-ENC",
            "Ordinary PowerShell -EncodedCommand (must stay lvl 0 rule 100130)",
            {
                "win": {
                    "system": {"channel": "Microsoft-Windows-Sysmon/Operational", "providerName": "Microsoft-Windows-Sysmon", "eventID": "1", "computer": "lab-host"},
                    "eventdata": {
                        "image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                        "originalFileName": "PowerShell.EXE",
                        "commandLine": "powershell.exe -EncodedCommand VwByAGkAdABlAC0ASABvAHMAdAAgACIAaABlAGwAbABvACIA",
                    },
                }
            },
            "100130",
            0,
        ),
    ]

    all_results: List[Dict[str, Any]] = []
    syn_results: List[Dict[str, Any]] = []

    try:
        start_sandbox()
        chunk_size = 500
        for start in range(0, len(json_lines), chunk_size):
            chunk = json_lines[start : start + chunk_size]
            tc = time.time()
            all_results.extend(run_logtest_batch(chunk))
            print(f"  candidate logtest {start + 1}-{start + len(chunk)}/{len(json_lines)} ({time.time() - tc:.1f}s)")
        syn_lines = [json.dumps(c[2], ensure_ascii=False) for c in synthetic_cases]
        syn_results = run_logtest_batch(syn_lines)
    finally:
        stop_sandbox()

    # Map real events by (computer, rid) and rid
    by_comp_rid: Dict[tuple[str, str], tuple[Any, Dict[str, Any]]] = {}
    for ev, r in zip(events, all_results):
        by_comp_rid[(ev.system.computer or "", ev.system.event_record_id or "")] = (ev, r)

    # Compute summaries
    rule_counts = Counter((r["rule_id"], r["level"], r["alert_generated"]) for r in all_results)
    severity_counts = Counter(r["level"] for r in all_results)
    decoder_counts = Counter(r["decoder"] for r in all_results)
    eid_rule_counts: Dict[str, Counter[str]] = defaultdict(Counter)
    for ev, r in zip(events, all_results):
        eid_rule_counts[ev.system.event_id or "MISSING"][f"{r['rule_id']}:lvl{r['level']}"] += 1

    # Key event regression matrix (real + synthetic)
    matrix_specs = [
        ("win-dc-807.attackrange.local", "721", "Boot wininit.exe -> lsass.exe 0x1fffff", "100118", 3, "Routine boot init lowered from lvl 7 (100114) to lvl 3 (100118)"),
        ("win-dc-807.attackrange.local", "722", "Boot csrss.exe -> lsass.exe 0x1fffff", "100116", 3, "Routine CSRSS registration lowered from lvl 7 (100114) to lvl 3 (100116)"),
        ("win-dc-807.attackrange.local", "924", "Routine svchost.exe -> lsass.exe 0x1400", "100113", 3, "Existing Phase 2 baseline unchanged"),
        ("win-dc-807.attackrange.local", "1122", "PowerShell -> lsass.exe 0x1410 (no dump DLL)", "100119", 8, "Analyst review tier (lvl 8) instead of lvl 12; NOT suppressed"),
        ("win-dc-262.attackrange.local", "204850", "taskmgr.exe -> lsass.exe 0x1410 (UI)", "100114", 7, "Remains lvl 7 review (no dbgcore.dll)"),
        ("win-dc-262.attackrange.local", "205111", "taskmgr.exe -> lsass.exe 0x1fffff (UI)", "100114", 7, "Remains lvl 7 review (no dbgcore.dll)"),
        ("win-dc-262.attackrange.local", "205113", "taskmgr.exe -> lsass.exe 0x1fffff (dbgcore.DLL dump)", "100117", 12, "Escalated from lvl 7 (100114) to lvl 12 (100117, T1003.001)"),
        ("win-dc-807.attackrange.local", "5435", "procdump64.exe -> lsass.exe 0x1fffff", "100115", 12, "Existing Phase 2 detection preserved"),
        ("win-dc-262.attackrange.local", "180245", "notprocdump64.exe -> lsass.exe 0x1fffff", "100115", 12, "Renamed ProcDump EID 10 detection preserved"),
        ("win-dc-807.attackrange.local", "5579", "rundll32.exe comsvcs -> lsass.exe 0x1fffff", "100115", 12, "comsvcs EID 10 detection preserved"),
        ("win-dc-807.attackrange.local", "5576", "Outflank-Dumpert.exe -> lsass.exe 0x1fffff", "100115", 12, "Dumpert EID 10 detection preserved"),
        ("win-dc-807.attackrange.local", "5249", "Temp\\644c305e.exe CreateRemoteThread -> lsass.exe", "100122", 12, "Existing Phase 2 EID 8 detection preserved"),
        ("win-dc-807.attackrange.local", "34", "Non-LSASS svchost.exe -> sysmon64.exe", "100110", 0, "Non-LSASS ProcessAccess remains suppressed"),
        ("win-dc-807.attackrange.local", "5581", "EID 1: mimikatz.exe sekurlsa::minidump (offline)", "100132", 12, "New EID 1 detection closes offline Mimikatz blind spot"),
        ("win-dc-807.attackrange.local", "5608", "EID 1: pypykatz live lsa", "100132", 12, "New EID 1 detection catches pypykatz execution"),
        ("win-dc-807.attackrange.local", "5535", "EID 1: rundll32.exe comsvcs.dll MiniDump 868", "100132", 12, "New EID 1 behavior detection for comsvcs MiniDump"),
        ("win-dc-807.attackrange.local", "5419", "EID 1: procdump64.exe -ma lsass.exe", "100132", 12, "New EID 1 behavior detection for procdump -ma lsass"),
        ("win-dc-262.attackrange.local", "180234", "EID 1: notprocdump64.exe -ma lsass.exe", "100132", 12, "New EID 1 behavior detection catches renamed binary"),
        ("win-dc-807.attackrange.local", "5118", "EID 1: wce.exe -o wce-output.txt", "100133", 10, "Supplementary known tool binary detection"),
        ("win-dc-807.attackrange.local", "5561", "EID 1: Outflank-Dumpert.exe", "100133", 10, "Supplementary known tool binary detection"),
        ("win-dc-807.attackrange.local", "5104", "EID 1: cmd.exe /c wce.exe -o", "100135", 8, "Wrapper command invoking wce.exe -o"),
        ("win-dc-807.attackrange.local", "5547", "EID 1: cmd.exe /c Outflank-Dumpert.exe", "100135", 8, "Wrapper command invoking Outflank-Dumpert.exe"),
        ("win-dc-807.attackrange.local", "96", "EID 1: PowerShell -EncodedCommand (ordinary/ART)", "100130", 0, "Generic -EncodedCommand is NOT escalated to high severity"),
        ("win-dc-807.attackrange.local", "5434", "EID 11: lsass_dump.dmp (procdump64)", "100142", 10, "New EID 11 LSASS dump file detection"),
        ("win-dc-807.attackrange.local", "5578", "EID 11: lsass-comsvcs.dmp (rundll32)", "100142", 10, "New EID 11 LSASS dump file detection"),
        ("win-dc-807.attackrange.local", "5575", "EID 11: dumpert.dmp (Outflank-Dumpert)", "100142", 10, "New EID 11 Dumpert dump file detection"),
        ("win-dc-262.attackrange.local", "205112", "EID 11: lsass (2).DMP (taskmgr)", "100142", 10, "New EID 11 Task Manager LSASS dump file detection"),
        ("win-dc-807.attackrange.local", "1141", "EID 1: C:\\Users\\Public\\splunkd.exe (deferred)", "100130", 0, "Deferred Proposal 10 / non-T1003.001 masquerade"),
    ]

    matrix_rows: List[Dict[str, Any]] = []
    all_passed = True
    for comp, rid, pattern, exp_rule, exp_lvl, note in matrix_specs:
        ev, r = by_comp_rid[(comp, rid)]
        passed = (r["rule_id"] == exp_rule and r["level"] == exp_lvl)
        if not passed:
            all_passed = False
        matrix_rows.append(
            {
                "Case Type": "Real Dataset",
                "Computer": comp,
                "Event ID": ev.system.event_id,
                "Record ID": rid,
                "Pattern": pattern,
                "Expected Rule": exp_rule,
                "Expected Severity": exp_lvl,
                "Actual Rule": r["rule_id"],
                "Actual Severity": r["level"],
                "MITRE": r["mitre_ids"] or "",
                "Result": "PASS" if passed else "FAIL",
                "Notes": note,
            }
        )

    for (sid, desc, _, exp_rule, exp_lvl), r in zip(synthetic_cases, syn_results):
        passed = (r["rule_id"] == exp_rule and r["level"] == exp_lvl)
        if not passed:
            all_passed = False
        matrix_rows.append(
            {
                "Case Type": "Synthetic Edge",
                "Computer": "lab-host",
                "Event ID": "10" if sid != "SYN-PS-ORDINARY-ENC" else "1",
                "Record ID": sid,
                "Pattern": desc,
                "Expected Rule": exp_rule,
                "Expected Severity": exp_lvl,
                "Actual Rule": r["rule_id"],
                "Actual Severity": r["level"],
                "MITRE": r["mitre_ids"] or "",
                "Result": "PASS" if passed else "FAIL",
                "Notes": "Verifies guardrail does not over-suppress or miss suspicious variant",
            }
        )

    # Check ALL EID 1 alerts fired (so we can inspect for unexpected FPs!)
    eid1_alerts = [
        {
            "rid": ev.system.event_record_id,
            "computer": ev.system.computer,
            "rule_id": r["rule_id"],
            "level": r["level"],
            "image": ev.event_data.get("Image", ""),
            "original_file_name": ev.event_data.get("OriginalFileName", ""),
            "cmd_preview": ev.event_data.get("CommandLine", "").replace("\r", "").replace("\n", " | ")[:160],
        }
        for ev, r in zip(events, all_results)
        if ev.system.event_id == "1" and r["alert_generated"]
    ]
    eid11_alerts = [
        {
            "rid": ev.system.event_record_id,
            "computer": ev.system.computer,
            "rule_id": r["rule_id"],
            "level": r["level"],
            "image": ev.event_data.get("Image", ""),
            "target_filename": ev.event_data.get("TargetFilename", ""),
        }
        for ev, r in zip(events, all_results)
        if ev.system.event_id == "11" and r["alert_generated"]
    ]

    p35_by_rule = {f"{x['rule_id']}": x for x in p35["rule_counts"]}
    p36_by_rule = {
        f"{k[0]}": {"rule_id": k[0], "level": k[1], "alert_generated": k[2], "count": v}
        for k, v in rule_counts.most_common()
    }
    p35_by_sev = Counter()
    for x in p35["rule_counts"]:
        p35_by_sev[x["level"]] += x["count"]

    comparison = {
        "phase": "3.6",
        "mode": "offline_airgapped_ephemeral_container",
        "candidate_rules_file": str(CANDIDATE_XML),
        "live_manager_modified": False,
        "dataset_total_events": len(all_results),
        "elapsed_seconds": round(time.time() - t0, 2),
        "decoder_counts": dict(decoder_counts.most_common()),
        "all_regression_checks_passed": all_passed,
        "before_phase3_5": {
            "alerts_generated": sum(x["count"] for x in p35["rule_counts"] if x["alert_generated"]),
            "suppressed_level_0": sum(x["count"] for x in p35["rule_counts"] if not x["alert_generated"]),
            "by_severity": {str(k): v for k, v in sorted(p35_by_sev.items())},
            "by_rule_id": {k: p35_by_rule[k] for k in sorted(p35_by_rule)},
        },
        "after_phase3_6_candidate": {
            "alerts_generated": sum(v for k, v in rule_counts.items() if k[2]),
            "suppressed_level_0": sum(v for k, v in rule_counts.items() if not k[2]),
            "by_severity": {str(k): v for k, v in sorted(severity_counts.items())},
            "by_rule_id": {k: p36_by_rule[k] for k in sorted(p36_by_rule)},
            "eid_rule_matrix": {
                eid: dict(cnt.most_common())
                for eid, cnt in sorted(eid_rule_counts.items(), key=lambda x: int(x[0]) if x[0].isdigit() else 999)
            },
        },
        "eid1_alerts_fired": eid1_alerts,
        "eid11_alerts_fired": eid11_alerts,
        "regression_summary": {
            "total_checks": len(matrix_rows),
            "passed": sum(1 for row in matrix_rows if row["Result"] == "PASS"),
            "failed": sum(1 for row in matrix_rows if row["Result"] == "FAIL"),
        },
    }

    out_json = PROJECT_ROOT / "docs" / "phase3_6_detection_comparison.json"
    out_json.write_text(json.dumps(comparison, indent=2), encoding="utf-8")

    out_csv = PROJECT_ROOT / "docs" / "phase3_6_regression_matrix.csv"
    fieldnames = [
        "Case Type", "Computer", "Event ID", "Record ID", "Pattern",
        "Expected Rule", "Expected Severity", "Actual Rule", "Actual Severity",
        "MITRE", "Result", "Notes",
    ]
    with out_csv.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(matrix_rows)

    print(f"\n=== PHASE 3.6 REGRESSION COMPLETE ({comparison['elapsed_seconds']}s) ===")
    print("BEFORE (Phase 3.5) alerts:", comparison["before_phase3_5"]["alerts_generated"], "by_sev:", comparison["before_phase3_5"]["by_severity"])
    print("AFTER  (Phase 3.6) alerts:", comparison["after_phase3_6_candidate"]["alerts_generated"], "by_sev:", comparison["after_phase3_6_candidate"]["by_severity"])
    print("Regression checks:", comparison["regression_summary"])
    for row in matrix_rows:
        if row["Result"] != "PASS":
            print(f"  FAIL: {row['Record ID']} expected {row['Expected Rule']}:lvl{row['Expected Severity']} got {row['Actual Rule']}:lvl{row['Actual Severity']}")
    print(f"\nEID 1 alerts fired ({len(eid1_alerts)}):")
    for a in eid1_alerts:
        print(f"  RID={a['rid']:6s} rule={a['rule_id']} lvl={a['level']:2d} orig={a['original_file_name']} cmd={a['cmd_preview']}")
    print(f"\nEID 11 alerts fired ({len(eid11_alerts)}):")
    for a in eid11_alerts:
        print(f"  RID={a['rid']:6s} rule={a['rule_id']} lvl={a['level']:2d} {a['image']} -> {a['target_filename']}")
    print(f"\nWrote {out_json} and {out_csv}")


if __name__ == "__main__":
    main()
