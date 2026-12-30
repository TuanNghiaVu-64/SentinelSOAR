# Phase 3.5 — Offline Detection Validation Audit Report

> **Audit Scope & Safety Confirmation:** This audit was strictly **read-only and offline**. No events were replayed into Wazuh, no live rules/decoders/agent configs were modified, no Wazuh containers were restarted, and no existing Phase 1–3 files, SQLite databases, or checkpoints were altered.

---

## 1. Executive Summary

We audited all **7,960** Sysmon XML events in `windows-sysmon.log` using the existing Phase 1 parser (`src/wazuh_soar/parser.py`), exact JSONL serializer (`to_wazuh_json()`), and **all 7,960 events were evaluated offline through Wazuh 4.14.9 `wazuh-logtest`** against the deployed custom ruleset (`/var/ossec/etc/rules/local_sysmon_replay_rules.xml`, SHA-256 `4c7ff0479d48ba2d77e4294156c467ef9e655946b6d137e1dcbf23d6877ae1a0`).

**Key headline results:**
- **Parsing reliability:** **7,960 / 7,960 (100%)** valid parsed events, **0 malformed**, **4/4 multiline** events properly reassembled and JSONL round-trip verified, **0 duplicate** XML fingerprints or `(Computer, EventRecordID)` pairs.
- **Decoder coverage:** **7,960 / 7,960 (100%)** matched Wazuh's `json` decoder. **0** events matched stock Windows Event Channel rules (expected because ingestion uses `log_format=json`, not live `eventchannel`).
- **Rule outcomes across 7,960 events:**
  - **7,760 (97.49%)** suppressed at level `0` (`6,746` non-LSASS EID 10 + `1,014` other Event IDs).
  - **200 (2.51%)** generate alerts (level ≥ 3): `106` low-severity baseline (`100113`: 103, `100112`: 3), `5` medium review (`100114`: level 7), and **`89` high-severity** (`100115`: 52, `100122`: 37).
- **Important gaps found:**
  1. `taskmgr.exe` LSASS memory dump (`RID 205113`, `dbgcore.DLL` + `lsass (2).DMP`) is **under-classified** at level `7` with **no `T1003.001` tag**.
  2. **All non-EID-10/EID-8 Event IDs (`1,014` events)** have zero detection rules — missing offline Mimikatz dump parsing (`RID 5581`), `pypykatz live lsa` (`RID 5608`), direct credential-dump command lines, `6` LSASS `.dmp` file creations (`EID 11`), `WCESERVICE`/ProcDump registry artifacts (`EID 13`), and a masquerading C2 binary (`C:\Users\Public\splunkd.exe`, `RID 1141`).
  3. **3 potential false positives / noisy findings:** `wininit.exe` (`RID 721`) and `csrss.exe` (`RID 722`) boot-time LSASS handles trigger `100114` (level `7`); `powershell.exe` (`RID 1122`) triggers `100115` (level `12`, `T1003.001`) via `.NET` JIT without `dbgcore`/`comsvcs` before Atomic Red Team execution begins.
  4. **Alert flooding risk:** One WCE service execution (`644c305e-30f4-470b-b616-d924c3206d1d.exe`) emits **75 of 89 (84%)** level-12 alerts (`38` EID 10 + `37` EID 8).

**Final Readiness Status:** **`READY AFTER REQUIRED FIXES`** (see Section 13).

---

## 2. Dataset Overview

| Property | Value |
|---|---|
| Source file (read-only) | `C:\Projects\attack_data\datasets\attack_techniques\T1003.001\atomic_red_team\windows-sysmon.log` |
| Total raw lines | `7,974` (`0` blank) |
| Total `<Event>` records | `7,960` |
| Hosts (`Computer`) | `win-dc-807.attackrange.local` (`7,171`; `2020-11-03T15:50:18.511Z` → `15:59:24.810Z`)<br>`win-dc-262.attackrange.local` (`789`; `2021-02-03T16:48:31.860Z` → `21:35:22.178Z`) |
| Provider / Channel | `Microsoft-Windows-Sysmon` / `Microsoft-Windows-Sysmon/Operational` (`7,960 / 7,960`) |
| Live-pipeline verified so far | **`3 / 7,960`** (`RID 924`, `RID 5435`, `RID 5249` in Phase 2) |

> **Important caveat:** The dataset comes from Splunk's Attack Range executing Atomic Red Team T1003.001 tests, **plus** background Windows/Splunk noise and an unrelated Caldera Sandcat agent (`C:\Users\Public\splunkd.exe` / `sandcat.exe`). Membership in this dataset does **not** make an event malicious.

---

## 3. Parsing Coverage

| Check | Result | Notes |
|---|---|---|
| Discovered & parsed events | `7,960 / 7,960` (100%) | Zero skipped or dropped |
| Malformed records | `0` | Verified via `parse_xml_log_file()` |
| Single-line XML records | `7,956` | Cleanly parsed |
| Multiline XML records | `4` | `RID 4263`, `4318`, `4380`, `4437` (EID 1 PowerShell download cradles) |
| Multiline JSONL round-trip | `4 / 4` PASS | `jsonl_has_raw_newline=False`, exact `CommandLine` preserved (`6`, `3`, `1`, `4` embedded `\n`) |
| Duplicate SHA-256 XML fingerprints | `0` | `7,960` unique fingerprints |
| Duplicate `(Computer, EventRecordID)` | `0` | `7,960` unique host-scoped record IDs |
| Existing automated tests | `15` total: `12` OK, `3` skipped | 3 live Indexer tests skipped because env creds weren't exported in audit shell |

---

## 4. Field Extraction Coverage

### Common `<System>` Fields
All **15** normalized `<System>` fields (`provider_name`, `provider_guid`, `event_id`, `version`, `level`, `task`, `opcode`, `keywords`, `time_created`, `event_record_id`, `execution_process_id`, `execution_thread_id`, `channel`, `computer`, `security_user_id`) are **present and non-empty in `7,960 / 7,960` (100%)** events. Original `SystemTime` precision (7–9 fractional digits) and `raw_xml` are preserved verbatim.

### Key `<EventData>` Fields by Event ID

| EID | Count | Key Fields Checked | XML Presence | Non-Empty / Non-`-` Notes |
|---:|---:|---|---|---|
| 1 | 421 | `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine`, `ProcessId`, `ParentProcessId`, `User`, `Hashes`, `ProcessGuid`, `ParentProcessGuid` | **100%** | `ParentCommandLine='-'` in 2 boot events (`RID 710` `csrss.exe`, `RID 715` `winlogon.exe`, parent `smss.exe`) — legitimately absent at OS boot |
| 3 | 31 | `Image`, `DestinationIp`, `DestinationPort`, `Protocol`, `SourceIp`, `SourcePort`, `Initiated` | **100%** | All 31 populated |
| 4 | 2 | `UtcTime`, `State`, `Version`, `SchemaVersion` | **100%** | All 2 populated |
| 5 | 2 | `Image`, `ProcessId`, `ProcessGuid`, `UtcTime` | **100%** | All 2 populated |
| 6 | 8 | `ImageLoaded`, `Hashes`, `Signed`, `Signature`, `SignatureStatus` | **100%** | All 8 populated |
| 8 | 37 | `SourceImage`, `TargetImage`, `StartAddress`, `StartModule`, `StartFunction`, `SourceProcessGuid`, `TargetProcessGuid`, `NewThreadId` | **100%** | `StartModule='-'` and `StartFunction='-'` in all 37 (meaningful unbacked-memory injection signal, not a parser miss) |
| 10 | 6,909 | `SourceImage`, `TargetImage`, `GrantedAccess`, `CallTrace`, `SourceProcessGUID`, `TargetProcessGUID`, `SourceProcessId`, `TargetProcessId` | **100%** | All 6,909 populated |
| 11 | 382 | `Image`, `TargetFilename`, `CreationUtcTime`, `ProcessId`, `ProcessGuid` | **100%** | All 382 populated |
| 12 | 8 | `EventType`, `Image`, `TargetObject`, `ProcessId`, `ProcessGuid` | **100%** | All 8 populated |
| 13 | 59 | `EventType`, `Image`, `TargetObject`, `Details`, `ProcessId`, `ProcessGuid` | **100%** | All 59 populated |
| 16 | 1 | `UtcTime`, `Configuration`, `ConfigurationFileHash` | **100%** | Populated |
| 22 | 100 | `Image`, `QueryName`, `QueryStatus`, `QueryResults`, `ProcessId`, `ProcessGuid` | **100%** | `QueryResults='-'` in 11 failed/timed-out queries (statuses `1460`, `9003`, `9501`, `9560`) — legitimately empty DNS answers |

*(Machine-readable field counts are in [detection_validation_summary.json](detection_validation_summary.json).)*

---

## 5. Event ID Distribution & Semantic Findings

| EID | Meaning | Count | Investigative Value & Key Observations |
|---:|---|---:|---|
| 10 | ProcessAccess | 6,909 | **`163`** target `lsass.exe`; `6,746` target other processes (`sysmon64.exe`: 3,718, `svchost.exe`: 622, `powershell.exe`: 389, `cmd.exe`: 253, etc.). `1,440` non-LSASS events carry `0x1fffff`/`0x1410`/`0x40` (mostly `conhost`/`csrss`/`splunkd`). |
| 1 | ProcessCreate | 421 | High value: includes `mimikatz.exe` (`RID 5581`), `pypykatz` (`RID 5608`), `rundll32 comsvcs MiniDump` (`RID 5535`), `procdump`/`notprocdump`, `wce.exe`, `Outflank-Dumpert`, `55` `-EncodedCommand` PowerShell invocations, `4` multiline download cradles, and `C:\Users\Public\splunkd.exe` (`RID 1141`). |
| 11 | FileCreate | 382 | High corroborating value: **`6` `.dmp` LSASS dump files** (`lsass_dump.dmp`×3, `lsass-comsvcs.dmp`, `dumpert.dmp`, `lsass (2).DMP`), `sandcat.exe`, `splunkd.exe`, and WCE binary `644c305e...exe`. Remaining ~370 are Atomic scripts, `.ps1` policy tests, and temp DLLs. |
| 22 | DNSQuery | 100 | Context/enrichment: mostly AD SRV records (`attackrange.local`) and tool-download domains (`github.com`, `raw.githubusercontent.com`, `download.sysinternals.com`, `www.ampliasecurity.com`). |
| 13 | RegistryValueSet | 59 | Corroborating value: `WCESERVICE\ImagePath` & `Start` (`RID 5145`, `5146`, `5346`), `Sysinternals\ProcDump\EulaAccepted` (`6` events across `procdump`/`notprocdump`). Remainder is `W32Time`/`NetworkList` noise. |
| 8 | CreateRemoteThread | 37 | **All 37** are `644c305e-30f4-470b-b616-d924c3206d1d.exe` → `lsass.exe` (`StartModule='-'`, `StartFunction='-'`), correlated via `SourceProcessGUID` with `EID 1 RID 5147` (parent `services.exe`) and `38` EID 10 events. |
| 3 | NetworkConnect | 31 | Context: `30` PowerShell connections (HTTPS GitHub/Azure/Akamai + LDAP `389`), plus `1` suspicious `C:\Users\Public\splunkd.exe -> tcp://10.0.1.12:7010`. |
| 6 | DriverLoad | 8 | Informational: all `8` validly signed (`Amazon Web Services, Inc.` Xen drivers + `Riverbed Technology, Inc.` `npf.sys`). |
| 12 | RegistryObject | 8 | Contextual: all `8` are `WMIADAP.EXE` performance-counter cleanup. |
| 4 | SysmonServiceState | 2 | Informational: both `State='Started'` (v12.01, SchemaVersion `4.40`). |
| 5 | ProcessTerminate | 2 | Contextual: both terminate WCE temp binary `644c305e...exe` (`RID 5347`, `5348`). |
| 16 | SysmonConfigChange | 1 | Informational: initial load of `AttackRangeSysmon.xml`. |

---

## 6. Deep Dive: LSASS Process Access (`EID 10`, `n = 163`)

Every single `lsass` match resolves cleanly to `C:\Windows\system32\lsass.exe` (0 oddly cased/spoofed paths).

| Source Process | Host | Access | Count | `CallTrace` / Context | Assessment |
|---|---|---|---:|---|---|
| `svchost.exe` | `win-dc-807` | `0x1400`, `0x1000`, `0x100000` | 101 | Routine LSM/RPC (`lsm.dll`, `RPCRT4.dll`) | Normal OS baseline (`100113`, lvl 3) |
| `services.exe` | `win-dc-807` | `0x1000` | 1 | Routine RPC | Normal OS baseline (`100113`, lvl 3) |
| `wininit.exe` | `win-dc-807` | `0x1000000` | 1 | Boot init (`RID 723`) | Normal OS baseline (`100113`, lvl 3) |
| `wininit.exe` | `win-dc-807` | `0x1fffff` | 1 | Boot `CreateProcess` (`RID 721`, same ms as `RID 720`) | Likely benign (**FP at lvl 7**) |
| `csrss.exe` | `win-dc-807` | `0x1fffff` | 1 | `basesrv.DLL`/`CSRSRV.dll` (`RID 722`) | Likely benign (**FP at lvl 7**) |
| `taskmgr.exe` | `win-dc-262` | `0x1000`, `0x1400` | 3 | Routine Task Manager UI (`RID 204847–204849`) | Normal UI (`100112`, lvl 3) |
| `taskmgr.exe` | `win-dc-262` | `0x1410`, `0x1fffff` (UI) | 2 | `RID 204850` / `205111` (DUI70/DUser UI) | Needs review (`100114`, lvl 7) |
| `taskmgr.exe` | `win-dc-262` | `0x1fffff` (`dbgcore.DLL`) | 1 | `RID 205113` + `EID 11` `lsass (2).DMP` | **Actual dump — under-classified (`100114`, lvl 7, no MITRE)** |
| `powershell.exe` | `win-dc-807` | `0x1410` | 1 | `RID 1122`, `System.ni.dll` + `UNKNOWN()`, pre-ART boot | **Uncertain / Potential FP (`100115`, lvl 12)** |
| `Temp\644c305e...exe` | `win-dc-807` | `0x1fffff` | 38 | WCE service (`WCESERVICE`) | True Positive (`100115`, lvl 12; high volume) |
| `procdump64.exe` | both | `0x1fffff` | 4 | `dbgcore.DLL` on dump + `lsass_dump.dmp` | True Positive (`100115`, lvl 12) |
| `procdump.exe` | both | `0x1fffff` | 2 | 32-bit launcher (`wow64`) | True Positive (`100115`, lvl 12) |
| `notprocdump64.exe` | `win-dc-262` | `0x1fffff` | 2 | Renamed ProcDump (`dbgcore.DLL` + `lsass_dump.dmp`) | True Positive (`100115`, lvl 12) |
| `notprocdump.exe` | `win-dc-262` | `0x1fffff` | 1 | Renamed 32-bit launcher | True Positive (`100115`, lvl 12) |
| `Outflank-Dumpert.exe` | `win-dc-807` | `0x1fffff` | 2 | Direct syscalls + `dbgcore.DLL` + `dumpert.dmp` | True Positive (`100115`, lvl 12) |
| `rundll32.exe` | `win-dc-807` | `0x1410`, `0x1fffff` | 2 | `comsvcs.dll` + `dbgcore.DLL` + `lsass-comsvcs.dmp` | True Positive (`100115`, lvl 12) |

---

## 7. Existing Wazuh Rules Evaluation (`local_sysmon_replay_rules.xml`, All 7,960 Events)

Evaluated offline in **`36.25s`** via `wazuh-logtest v4.14.9` (16 batches × 500 events).

| Rule ID | Level | Alert? | Offline Matches | Live-Verified? | Known Limitation |
|---:|---:|---|---:|---|---|
| `100100` | `0` | No | `1,014` | Indirect | Catch-all for EIDs `1, 3, 4, 5, 6, 11, 12, 13, 16, 22`; no child rules |
| `100110` | `0` | No | `6,746` | `wazuh-logtest` only | Suppresses all non-LSASS EID 10 (by design for T1003.001) |
| `100112` | `3` | Yes | `3` | No | Catches `taskmgr.exe` `0x1000`/`0x1400` because it isn't in `100113` |
| `100113` | `3` | Yes | `103` | **Yes (`RID 924`)** | Emits 103 low-level alerts at manager `log_alert_level=3` |
| `100114` | `7` | Yes | `5` | `wazuh-logtest` only | Conflates boot `wininit`/`csrss` FPs, TaskMgr UI, and TaskMgr dump (`RID 205113`) |
| `100115` | `12` | Yes | `52` | **Yes (`RID 5435`)** | Flags `powershell.exe` `RID 1122` at lvl 12; exact mask list omits `0x101410`/`0x1f3fff` |
| `100120` | `0` | No | `0` | No | All 37 EID 8 events target LSASS, so all escalate to `100122` |
| `100122` | `12` | Yes | `37` | **Yes (`RID 5249`)** | Emits 37 alerts for a single WCE process run |
| *(stock rules)* | — | — | `0` | Verified | `decoded_as: json` bypasses `windows_eventchannel` rules (`60000+`) |

*Full expected-vs-actual breakdown is saved in [detection_validation_matrix.csv](detection_validation_matrix.csv) (`26` pattern rows across all 12 Event IDs).*

---

## 8. Potential False Positives, Potential Misses & Uncertain Events

- **Potential False Positives:**
  1. `100114` (lvl 7) on `wininit.exe` (`RID 721`) and `csrss.exe` (`RID 722`) boot-time process/subsystem registration.
  2. `100115` (lvl 12, `T1003.001`) on `powershell.exe` (`RID 1122`, `0x1410`, `.NET` `System.ni.dll`, no dump DLLs, pre-ART boot).
  3. High low-level volume from `100113` (lvl 3, `103` alerts) if the dashboard displays level 3 by default.
- **Potential Missed / Under-Classified Detections:**
  1. `taskmgr.exe` LSASS dump (`RID 205113`, `dbgcore.DLL` + `lsass (2).DMP`) → only lvl 7, no `T1003.001`.
  2. `mimikatz.exe` offline minidump read (`EID 1 RID 5581`) → lvl `0` (does not touch LSASS directly).
  3. `pypykatz live lsa` (`EID 1 RID 5608`) → lvl `0` (no EID 10 captured).
  4. `9` direct credential-dump command lines (`EID 1`), `6` `.dmp` file creations (`EID 11`), `7` `WCESERVICE`/ProcDump registry writes (`EID 13`), and masquerading `C:\Users\Public\splunkd.exe` (`EID 1 RID 1141`, `EID 11`, `EID 3`).
- **Uncertain Classifications:** `RID 1122` (`powershell.exe` `0x1410` without dump DLLs), `RID 204850`/`205111` (`taskmgr.exe` UI pre-dump), and `55` `-EncodedCommand` PowerShell wrappers (not base64-decoded in this audit).

---

## 9. Answers to Readiness Questions

1. **Is the parser reliable across all 7,960 events?** **Yes** — 7,960/7,960 parsed, 0 malformed, 4/4 multiline round-trip intact.
2. **Are relevant fields extracted correctly?** **Yes** — 100% of 15 `<System>` fields and 100% of expected `<EventData>` keys are present; dash (`-`) values reflect genuine source absence (boot parents, unbacked remote threads, failed DNS lookups).
3. **Which Event IDs are adequately covered?** **EID 8** (100% covered) and **EID 10** (broadly covered, with two minor tuning issues).
4. **Which Event IDs lack meaningful detection coverage?** **EID 1, 3, 11, 13** (high-value missed signals) and **EID 4, 5, 6, 12, 16, 22** (mostly informational/contextual).
5. **Which suspicious patterns are currently detected?** `procdump64`, `procdump`, renamed `notprocdump64`/`notprocdump`, `Outflank-Dumpert`, `rundll32 comsvcs.dll`, WCE service `644c305e...exe` (both EID 10 and EID 8).
6. **Which suspicious patterns may be missed?** TaskMgr LSASS dump (under-classified), Mimikatz offline dump parsing, `pypykatz` EID 1, `.dmp` file creation, `WCESERVICE`/ProcDump registry keys, `C:\Users\Public\splunkd.exe` masquerade.
7. **Are existing rules too broad, too narrow, or reasonably scoped?** **Reasonably scoped for EID 10/8 LSASS core**, slightly **too broad** on `100114`/`100115` (boot FPs, PowerShell `0x1410` without dump DLLs), and **too narrow** overall because EID 1/11/13 have zero rules and `100114` misses `dbgcore.DLL`.
8. **What should be fixed before full replay?** Implement at minimum **Proposals 1, 2, 3, 6 (core EID 1 `100132`), and 7 (EID 11 `.dmp`)** from [rule_improvement_proposals.md](rule_improvement_proposals.md), verify them with `wazuh-logtest`, and decide whether to keep `100113` at level `3` or quiet it to `0`.
9. **Is the system ready for a controlled batch replay?** **Yes, after the targeted rule fixes above** (and plan incident grouping in Phase 4 to handle the 75-alert WCE burst).

---

## 10. Final Readiness Status

# **`READY AFTER REQUIRED FIXES`**

The parser, JSONL normalizer, Windows agent ingestion path, and Wazuh Indexer integration are solid and proven. Before replaying the complete 7,960-event dataset, apply the small set of high-value rule refinements documented in [rule_improvement_proposals.md](rule_improvement_proposals.md) (especially `dbgcore.DLL` escalation in `100114`, boot `wininit`/`csrss` noise reduction, expanded `GrantedAccess` masks, and minimal EID 1 / EID 11 / EID 13 rules) and re-run a small controlled batch replay to verify live end-to-end alerting.

---

## 11. What Was Tested vs Not Tested

- **Tested empirically:** Full 7,960-event XML parsing, field completeness, duplicate checks, multiline JSONL round-trip, and **all 7,960 events evaluated offline via `wazuh-logtest v4.14.9`**.
- **Previously verified live (Phase 2–3):** Only **`3` events** (`RID 924`, `RID 5435`, `RID 5249`) through the Windows agent → Manager → Indexer → SQLite pipeline.
- **Inferred / not tested:** Base64 decoding of the 55 `-EncodedCommand` PowerShell strings; live Filebeat throughput and Indexer ingestion latency under a 7,960-event burst; Windows agent behavior under rapid multi-MB JSONL appends.
