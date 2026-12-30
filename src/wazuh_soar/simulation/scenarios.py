"""Static catalog of Phase E3 synthetic Sysmon attack scenarios.

All 4 scenarios are crafted strictly to match the existing live Wazuh custom
rules (`100100–100142` in `/var/ossec/etc/rules/local_sysmon_replay_rules.xml`)
with zero rule modifications.

No real attacks, binaries, or OS commands are ever executed.
"""

from __future__ import annotations

from typing import Dict, List

from .models import ScenarioDefinition, ScenarioStepSpec

SCENARIO_CATALOG: Dict[str, ScenarioDefinition] = {
    "syn_lsass_procdump": ScenarioDefinition(
        scenario_id="syn_lsass_procdump",
        name="LSASS Access & Dump via ProcDump",
        description=(
            "Simulates a three-stage credential-dumping chain using ProcDump: "
            "process creation with `-ma lsass.exe`, high-privilege LSASS ProcessAccess "
            "with `dbgcore.dll` in the call trace, and creation of `lsass.dmp`."
        ),
        objective="Exercise ProcessCreate (EID 1), ProcessAccess (EID 10), and FileCreate (EID 11) LSASS dump detection.",
        mitre_techniques=["T1003.001"],
        mitre_tactics=["Credential Access"],
        default_user=r"LAB\sim-operator",
        default_tool_image=r"C:\Tools\procdump64.exe",
        default_lsass_pid=684,
        expected_detection_summary="Triggers Wazuh rules 100132 (level 12), 100115 (level 12), and 100142 (level 10).",
        event_sequence=[
            ScenarioStepSpec(
                step_seq=1,
                event_id="1",
                event_type="ProcessCreate",
                description="Simulated cmd.exe launches procdump64.exe with `-accepteula -ma lsass.exe`.",
                expected_rule_id="100132",
                expected_rule_level=12,
                expected_mitre_ids=["T1003.001"],
            ),
            ScenarioStepSpec(
                step_seq=2,
                event_id="10",
                event_type="ProcessAccess",
                description="Simulated procdump64.exe opens lsass.exe with 0x1fffff access and dbgcore.dll call trace.",
                expected_rule_id="100115",
                expected_rule_level=12,
                expected_mitre_ids=["T1003.001"],
            ),
            ScenarioStepSpec(
                step_seq=3,
                event_id="11",
                event_type="FileCreate",
                description="Simulated procdump64.exe writes `C:\\Temp\\lsass.dmp`.",
                expected_rule_id="100142",
                expected_rule_level=10,
                expected_mitre_ids=["T1003.001"],
            ),
        ],
    ),
    "syn_taskmgr_lsass_dump": ScenarioDefinition(
        scenario_id="syn_taskmgr_lsass_dump",
        name="Task Manager LSASS Memory Dump Chain",
        description=(
            "Simulates interactive credential dumping using built-in Windows Task Manager: "
            "TaskMgr accessing LSASS with `dbgcore.dll`/`dbghelp.dll` in the call trace, "
            "followed by creation of `lsass.DMP` under the user temp directory."
        ),
        objective="Verify dual-use system binary escalation (rule 100117, NOT routine 100114) paired with dump artifact creation (rule 100142).",
        mitre_techniques=["T1003.001"],
        mitre_tactics=["Credential Access"],
        default_user=r"LAB\sim-admin",
        default_tool_image=r"C:\Windows\system32\taskmgr.exe",
        default_lsass_pid=692,
        expected_detection_summary="Triggers Wazuh rules 100117 (level 12) and 100142 (level 10).",
        event_sequence=[
            ScenarioStepSpec(
                step_seq=1,
                event_id="10",
                event_type="ProcessAccess",
                description="Simulated taskmgr.exe accesses lsass.exe (0x1fffff) via dbgcore.dll/dbghelp.dll.",
                expected_rule_id="100117",
                expected_rule_level=12,
                expected_mitre_ids=["T1003.001"],
            ),
            ScenarioStepSpec(
                step_seq=2,
                event_id="11",
                event_type="FileCreate",
                description="Simulated taskmgr.exe creates `lsass.DMP` in the simulated user's Temp folder.",
                expected_rule_id="100142",
                expected_rule_level=10,
                expected_mitre_ids=["T1003.001"],
            ),
        ],
    ),
    "syn_lsass_remote_thread": ScenarioDefinition(
        scenario_id="syn_lsass_remote_thread",
        name="LSASS Remote Thread Injection",
        description=(
            "Simulates an untrusted user-space tool opening a full-access handle to LSASS "
            "followed immediately by CreateRemoteThread injection targeting `lsass.exe`."
        ),
        objective="Exercise ProcessAccess (EID 10) and CreateRemoteThread (EID 8) multi-technique detection (T1003.001 + T1055).",
        mitre_techniques=["T1003.001", "T1055"],
        mitre_tactics=["Credential Access", "Defense Evasion", "Privilege Escalation"],
        default_user=r"LAB\sim-redteam",
        default_tool_image=r"C:\Users\Public\injector.exe",
        default_lsass_pid=700,
        expected_detection_summary="Triggers Wazuh rules 100115 (level 12, T1003.001) and 100122 (level 12, T1003.001/T1055).",
        event_sequence=[
            ScenarioStepSpec(
                step_seq=1,
                event_id="10",
                event_type="ProcessAccess",
                description="Simulated injector tool opens lsass.exe with 0x1fffff access.",
                expected_rule_id="100115",
                expected_rule_level=12,
                expected_mitre_ids=["T1003.001"],
            ),
            ScenarioStepSpec(
                step_seq=2,
                event_id="8",
                event_type="CreateRemoteThread",
                description="Simulated injector tool creates a remote thread inside lsass.exe.",
                expected_rule_id="100122",
                expected_rule_level=12,
                expected_mitre_ids=["T1003.001", "T1055"],
            ),
        ],
    ),
    "syn_creddump_cmdline": ScenarioDefinition(
        scenario_id="syn_creddump_cmdline",
        name="Comsvcs MiniDump & PowerShell LSASS Review Chain",
        description=(
            "Simulates a LOLBin `rundll32.exe comsvcs.dll, MiniDump` command line, "
            "a lower-severity PowerShell LSASS limited-read event (0x1410 without dump DLLs) "
            "designed for analyst review, and creation of the resulting dump artifact."
        ),
        objective="Test LOLBin EID 1 detection (100132), nuanced PowerShell review tier (100119 level 8), and EID 11 dump detection (100142).",
        mitre_techniques=["T1003.001"],
        mitre_tactics=["Credential Access"],
        default_user=r"LAB\sim-analyst-target",
        default_tool_image=r"C:\Windows\System32\rundll32.exe",
        default_lsass_pid=716,
        expected_detection_summary="Triggers Wazuh rules 100132 (level 12), 100119 (level 8 review), and 100142 (level 10).",
        event_sequence=[
            ScenarioStepSpec(
                step_seq=1,
                event_id="1",
                event_type="ProcessCreate",
                description="Simulated rundll32.exe executes `comsvcs.dll, MiniDump <lsass_pid> C:\\Windows\\Temp\\lsass_comsvcs.dmp full`.",
                expected_rule_id="100132",
                expected_rule_level=12,
                expected_mitre_ids=["T1003.001"],
            ),
            ScenarioStepSpec(
                step_seq=2,
                event_id="10",
                event_type="ProcessAccess",
                description="Simulated PowerShell opens lsass.exe with 0x1410 access and no dump DLLs in CallTrace.",
                expected_rule_id="100119",
                expected_rule_level=8,
                expected_mitre_ids=["T1003.001"],
            ),
            ScenarioStepSpec(
                step_seq=3,
                event_id="11",
                event_type="FileCreate",
                description="Simulated rundll32.exe creates `C:\\Windows\\Temp\\lsass_comsvcs.dmp`.",
                expected_rule_id="100142",
                expected_rule_level=10,
                expected_mitre_ids=["T1003.001"],
            ),
        ],
    ),
}


def list_scenarios() -> List[ScenarioDefinition]:
    return list(SCENARIO_CATALOG.values())


def get_scenario(scenario_id: str) -> ScenarioDefinition:
    if scenario_id not in SCENARIO_CATALOG:
        raise KeyError(f"Scenario not found: {scenario_id}")
    return SCENARIO_CATALOG[scenario_id]
