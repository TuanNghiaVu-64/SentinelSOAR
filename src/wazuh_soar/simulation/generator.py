"""Pure-Python deterministic generator for synthetic Sysmon-shaped JSONL events.

Strict safety guarantees:
- NEVER spawns subprocesses, shells, PowerShell, or external binaries.
- NEVER accesses or modifies real endpoint hosts, files, processes, or accounts.
- Tags EVERY event with `soar_provenance.mode = "synthetic_simulation"` and
  `soar_provenance.synthetic = "true"`, omitting legacy `soar_replay`.
- Uses exact Wazuh JSON decoder field names (`win.system.*`, `win.eventdata.*`)
  compatible with existing custom rules `100100–100142`.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Dict, List

from wazuh_soar.telemetry.provenance import (
    build_provenance_envelope,
    compute_event_fingerprint,
)

from .models import GeneratedEvent, ScenarioDefinition, SimulationParameters

_SYSMON_PROVIDER = "Microsoft-Windows-Sysmon"
_SYSMON_GUID = "{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"
_SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
_LSASS_IMAGE = r"C:\Windows\system32\lsass.exe"
_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,126}[a-zA-Z0-9]$")


def _det_uuid(seed: str) -> str:
    """Derive a deterministic GUID string from a seed for reproducible ProcessGUIDs."""
    digest = hashlib.sha256(seed.encode("utf-8")).digest()[:16]
    return "{" + str(uuid.UUID(bytes=digest)).upper() + "}"


def _det_record_id(seed: str) -> str:
    """Derive a high synthetic EventRecordID (9000000–9999999) for clear separation."""
    num = int(hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8], 16)
    return str(9_000_000 + (num % 999_999))


def _format_sysmon_time(dt: datetime) -> str:
    """Format UTC datetime in Windows Sysmon ISO-8601 7-digit fractional form."""
    utc_dt = dt.astimezone(timezone.utc)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"


def _user_folder_name(simulated_user: str) -> str:
    leaf = simulated_user.rsplit("\\", 1)[-1]
    safe = "".join(ch for ch in leaf if ch.isalnum() or ch in ("-", "_"))
    return safe or "simuser"


def validate_simulated_host(hostname: str) -> str:
    cleaned = hostname.strip()
    if not cleaned or not _HOSTNAME_RE.match(cleaned):
        raise ValueError(
            "simulated_host must be a safe alphanumeric hostname (letters, digits, '.', '-', '_')."
        )
    return cleaned


def _base_system(
    *,
    event_id: str,
    version: str,
    task: str,
    system_time: str,
    record_id: str,
    process_id: str,
    computer: str,
) -> Dict[str, str]:
    return {
        "providerName": _SYSMON_PROVIDER,
        "providerGuid": _SYSMON_GUID,
        "eventID": event_id,
        "version": version,
        "level": "4",
        "task": task,
        "opcode": "0",
        "keywords": "0x8000000000000000",
        "systemTime": system_time,
        "eventRecordID": record_id,
        "processID": process_id,
        "threadID": "1200",
        "channel": _SYSMON_CHANNEL,
        "computer": computer,
        "securityUserID": "S-1-5-18",
    }


def _build_raw_steps(
    scenario: ScenarioDefinition,
    params: SimulationParameters,
    base_dt: datetime,
) -> List[tuple[str, str, Dict[str, Dict[str, str]]]]:
    """Return list of `(event_id, system_time, win_dict)` tuples for the scenario."""
    host = validate_simulated_host(params.simulated_host)
    user = params.simulated_user.strip() or scenario.default_user
    lsass_pid = params.lsass_pid or scenario.default_lsass_pid
    tool_img = (params.tool_image.strip() if params.tool_image else scenario.default_tool_image)
    run_id = params.run_id
    step_gap = max(params.step_delay_seconds, 0.5) if params.step_delay_seconds > 0 else 1.0

    lsass_guid = _det_uuid(f"{run_id}:lsass")
    parent_guid = _det_uuid(f"{run_id}:parent")
    tool_guid = _det_uuid(f"{run_id}:tool")
    ps_guid = _det_uuid(f"{run_id}:powershell")
    tool_pid = "4120"
    parent_pid = "3880"
    ps_pid = "5144"

    def ts_at(idx: int) -> str:
        return _format_sysmon_time(base_dt + timedelta(seconds=idx * step_gap))

    def utc_at(idx: int) -> str:
        return (base_dt + timedelta(seconds=idx * step_gap)).astimezone(timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S.%f"
        )[:-3]

    sid = scenario.scenario_id
    raw_steps: List[tuple[str, str, Dict[str, Dict[str, str]]]] = []

    if sid == "syn_lsass_procdump":
        t0, t1, t2 = ts_at(0), ts_at(1), ts_at(2)
        raw_steps.append((
            "1",
            t0,
            {
                "system": _base_system(
                    event_id="1", version="5", task="1", system_time=t0,
                    record_id=_det_record_id(f"{run_id}:1"), process_id="2200", computer=host,
                ),
                "eventdata": {
                    "utcTime": utc_at(0),
                    "processGuid": tool_guid,
                    "processId": tool_pid,
                    "image": tool_img,
                    "originalFileName": "procdump64.exe",
                    "commandLine": rf'"{tool_img}" -accepteula -ma lsass.exe C:\Temp\lsass.dmp',
                    "currentDirectory": r"C:\Temp\\",
                    "user": user,
                    "parentProcessGuid": parent_guid,
                    "parentProcessId": parent_pid,
                    "parentImage": r"C:\Windows\System32\cmd.exe",
                    "parentCommandLine": r"C:\Windows\System32\cmd.exe",
                },
            },
        ))
        raw_steps.append((
            "10",
            t1,
            {
                "system": _base_system(
                    event_id="10", version="3", task="10", system_time=t1,
                    record_id=_det_record_id(f"{run_id}:2"), process_id="2200", computer=host,
                ),
                "eventdata": {
                    "utcTime": utc_at(1),
                    "sourceProcessGUID": tool_guid,
                    "sourceProcessId": tool_pid,
                    "sourceThreadId": "4124",
                    "sourceImage": tool_img,
                    "targetProcessGUID": lsass_guid,
                    "targetProcessId": str(lsass_pid),
                    "targetImage": _LSASS_IMAGE,
                    "grantedAccess": "0x1fffff",
                    "callTrace": (
                        r"C:\Windows\SYSTEM32\ntdll.dll+9d2c4|"
                        r"C:\Windows\System32\KERNELBASE.dll+21a1e|"
                        r"C:\Windows\SYSTEM32\dbgcore.dll+10b4|"
                        + f"{tool_img}+8f20"
                    ),
                    "sourceUser": user,
                    "targetUser": r"NT AUTHORITY\SYSTEM",
                },
            },
        ))
        raw_steps.append((
            "11",
            t2,
            {
                "system": _base_system(
                    event_id="11", version="2", task="11", system_time=t2,
                    record_id=_det_record_id(f"{run_id}:3"), process_id="2200", computer=host,
                ),
                "eventdata": {
                    "utcTime": utc_at(2),
                    "processGuid": tool_guid,
                    "processId": tool_pid,
                    "image": tool_img,
                    "targetFilename": r"C:\Temp\lsass.dmp",
                    "creationUtcTime": utc_at(2),
                    "user": user,
                },
            },
        ))

    elif sid == "syn_taskmgr_lsass_dump":
        taskmgr_img = r"C:\Windows\system32\taskmgr.exe"
        user_dir = _user_folder_name(user)
        dump_path = rf"C:\Users\{user_dir}\AppData\Local\Temp\lsass.DMP"
        t0, t1 = ts_at(0), ts_at(1)
        raw_steps.append((
            "10",
            t0,
            {
                "system": _base_system(
                    event_id="10", version="3", task="10", system_time=t0,
                    record_id=_det_record_id(f"{run_id}:1"), process_id="2200", computer=host,
                ),
                "eventdata": {
                    "utcTime": utc_at(0),
                    "sourceProcessGUID": tool_guid,
                    "sourceProcessId": tool_pid,
                    "sourceThreadId": "4188",
                    "sourceImage": taskmgr_img,
                    "targetProcessGUID": lsass_guid,
                    "targetProcessId": str(lsass_pid),
                    "targetImage": _LSASS_IMAGE,
                    "grantedAccess": "0x1fffff",
                    "callTrace": (
                        r"C:\Windows\SYSTEM32\ntdll.dll+9d2c4|"
                        r"C:\Windows\System32\KERNELBASE.dll+21a1e|"
                        r"C:\Windows\SYSTEM32\dbghelp.dll+16210|"
                        r"C:\Windows\SYSTEM32\dbgcore.dll+10b4|"
                        r"C:\Windows\system32\taskmgr.exe+4ab12"
                    ),
                    "sourceUser": user,
                    "targetUser": r"NT AUTHORITY\SYSTEM",
                },
            },
        ))
        raw_steps.append((
            "11",
            t1,
            {
                "system": _base_system(
                    event_id="11", version="2", task="11", system_time=t1,
                    record_id=_det_record_id(f"{run_id}:2"), process_id="2200", computer=host,
                ),
                "eventdata": {
                    "utcTime": utc_at(1),
                    "processGuid": tool_guid,
                    "processId": tool_pid,
                    "image": taskmgr_img,
                    "targetFilename": dump_path,
                    "creationUtcTime": utc_at(1),
                    "user": user,
                },
            },
        ))

    elif sid == "syn_lsass_remote_thread":
        t0, t1 = ts_at(0), ts_at(1)
        raw_steps.append((
            "10",
            t0,
            {
                "system": _base_system(
                    event_id="10", version="3", task="10", system_time=t0,
                    record_id=_det_record_id(f"{run_id}:1"), process_id="2200", computer=host,
                ),
                "eventdata": {
                    "utcTime": utc_at(0),
                    "sourceProcessGUID": tool_guid,
                    "sourceProcessId": tool_pid,
                    "sourceThreadId": "4400",
                    "sourceImage": tool_img,
                    "targetProcessGUID": lsass_guid,
                    "targetProcessId": str(lsass_pid),
                    "targetImage": _LSASS_IMAGE,
                    "grantedAccess": "0x1fffff",
                    "callTrace": (
                        r"C:\Windows\SYSTEM32\ntdll.dll+9d2c4|"
                        r"C:\Windows\System32\KERNELBASE.dll+21a1e|"
                        + f"{tool_img}+33a0"
                    ),
                    "sourceUser": user,
                    "targetUser": r"NT AUTHORITY\SYSTEM",
                },
            },
        ))
        raw_steps.append((
            "8",
            t1,
            {
                "system": _base_system(
                    event_id="8", version="2", task="8", system_time=t1,
                    record_id=_det_record_id(f"{run_id}:2"), process_id="2200", computer=host,
                ),
                "eventdata": {
                    "utcTime": utc_at(1),
                    "sourceProcessGuid": tool_guid,
                    "sourceProcessId": tool_pid,
                    "sourceImage": tool_img,
                    "targetProcessGuid": lsass_guid,
                    "targetProcessId": str(lsass_pid),
                    "targetImage": _LSASS_IMAGE,
                    "newThreadId": "6120",
                    "startAddress": "0x00007FF912340000",
                    "startModule": r"C:\Windows\SYSTEM32\ntdll.dll",
                    "startFunction": "RtlUserThreadStart",
                    "sourceUser": user,
                    "targetUser": r"NT AUTHORITY\SYSTEM",
                },
            },
        ))

    elif sid == "syn_creddump_cmdline":
        rundll_img = r"C:\Windows\System32\rundll32.exe"
        ps_img = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        t0, t1, t2 = ts_at(0), ts_at(1), ts_at(2)
        raw_steps.append((
            "1",
            t0,
            {
                "system": _base_system(
                    event_id="1", version="5", task="1", system_time=t0,
                    record_id=_det_record_id(f"{run_id}:1"), process_id="2200", computer=host,
                ),
                "eventdata": {
                    "utcTime": utc_at(0),
                    "processGuid": tool_guid,
                    "processId": tool_pid,
                    "image": rundll_img,
                    "originalFileName": "RUNDLL32.EXE",
                    "commandLine": (
                        rf'rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump {lsass_pid} '
                        r'C:\Windows\Temp\lsass_comsvcs.dmp full'
                    ),
                    "currentDirectory": r"C:\Windows\Temp\\",
                    "user": user,
                    "parentProcessGuid": parent_guid,
                    "parentProcessId": parent_pid,
                    "parentImage": ps_img,
                    "parentCommandLine": r"powershell.exe -NoProfile",
                },
            },
        ))
        raw_steps.append((
            "10",
            t1,
            {
                "system": _base_system(
                    event_id="10", version="3", task="10", system_time=t1,
                    record_id=_det_record_id(f"{run_id}:2"), process_id="2200", computer=host,
                ),
                "eventdata": {
                    "utcTime": utc_at(1),
                    "sourceProcessGUID": ps_guid,
                    "sourceProcessId": ps_pid,
                    "sourceThreadId": "5180",
                    "sourceImage": ps_img,
                    "targetProcessGUID": lsass_guid,
                    "targetProcessId": str(lsass_pid),
                    "targetImage": _LSASS_IMAGE,
                    "grantedAccess": "0x1410",
                    "callTrace": (
                        r"C:\Windows\SYSTEM32\ntdll.dll+9d2c4|"
                        r"C:\Windows\System32\KERNELBASE.dll+21a1e|"
                        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe+1f40"
                    ),
                    "sourceUser": user,
                    "targetUser": r"NT AUTHORITY\SYSTEM",
                },
            },
        ))
        raw_steps.append((
            "11",
            t2,
            {
                "system": _base_system(
                    event_id="11", version="2", task="11", system_time=t2,
                    record_id=_det_record_id(f"{run_id}:3"), process_id="2200", computer=host,
                ),
                "eventdata": {
                    "utcTime": utc_at(2),
                    "processGuid": tool_guid,
                    "processId": tool_pid,
                    "image": rundll_img,
                    "targetFilename": r"C:\Windows\Temp\lsass_comsvcs.dmp",
                    "creationUtcTime": utc_at(2),
                    "user": user,
                },
            },
        ))
    else:  # pragma: no cover
        raise ValueError(f"Unsupported scenario_id: {sid!r}")

    return raw_steps


def generate_scenario_events(
    scenario: ScenarioDefinition,
    params: SimulationParameters,
) -> List[GeneratedEvent]:
    """Generate deterministic Sysmon-shaped JSON events tagged `synthetic_simulation`."""
    base_dt = (params.base_time_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    host = validate_simulated_host(params.simulated_host)
    raw_steps = _build_raw_steps(scenario, params, base_dt)

    generated: List[GeneratedEvent] = []
    for idx, (event_id, system_time, win_block) in enumerate(raw_steps, start=1):
        emitted_at = datetime.now(timezone.utc).isoformat()
        fp = compute_event_fingerprint(win_block)
        prov = build_provenance_envelope(
            run_id=params.run_id,
            mode="synthetic_simulation",
            source_ref_id=scenario.scenario_id,
            event_seq=idx,
            synthetic=True,
            fingerprint=fp,
            simulated_host=host,
            emitted_at=emitted_at,
        )
        # Synthetic events carry ONLY `soar_provenance` (never legacy `soar_replay`).
        payload: Dict[str, object] = {
            "win": win_block,
            "soar_provenance": prov,
        }
        generated.append(
            GeneratedEvent(
                event_seq=idx,
                event_id=event_id,
                event_timestamp=system_time,
                emitted_at=emitted_at,
                source_computer=host,
                event_fingerprint=fp,
                payload=payload,
            )
        )
    return generated
