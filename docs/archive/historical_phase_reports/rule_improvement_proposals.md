# Rule Improvement Proposals (Phase 3.5 Audit — NOT Implemented)

> **Status:** Design proposals only. **None of these changes have been applied** to `/var/ossec/etc/rules/local_sysmon_replay_rules.xml` or any Wazuh configuration. All proposed IDs stay in the `100100–100199` custom range so stock Wazuh rules remain untouched.

---

## Proposal 1 — Suppress/Lower Routine Boot-Time `wininit.exe` / `csrss.exe` LSASS Access (`100114`)

- **Existing behavior:** Rule `100114` (level `7`) matches any `(taskmgr|wininit|csrss|svchost|services).exe` accessing `lsass.exe` with `0x1fffff|0x1410|0x1010|0x1438|0x143a|40`.
- **Problem identified:** At OS startup (`RID 721` `wininit.exe` and `RID 722` `csrss.exe`, exact same millisecond as `wininit.exe` creating `lsass.exe` in `RID 720`), Windows legitimately opens `lsass.exe` with `0x1fffff` via `wininit.exe` / `basesrv.DLL` + `CSRSRV.dll`. Both fire level `7` analyst-review alerts (**Potential False Positive**).
- **Proposed matching conditions (new child rule `100116`):**
  ```xml
  <rule id="100116" level="3">
    <if_sid>100114</if_sid>
    <field name="win.eventdata.sourceImage" type="pcre2">(?i)^C:\\Windows\\system32\\csrss\.exe$</field>
    <field name="win.eventdata.callTrace" type="pcre2">(?i)\\basesrv\.DLL.*\\CSRSRV\.dll</field>
    <description>Sysmon Replay - Event 10: Expected CSRSS subsystem registration of LSASS</description>
    <group>sysmon_replay_lsass_routine,</group>
  </rule>
  ```
  For `wininit.exe`, require absence of `dbgcore.DLL`/`dbghelp.dll` AND legitimate `wininit.exe` call stack frames before lowering to level `3`.
- **Expected benefit:** Eliminates known boot-time false-positive review alerts without ignoring anomalous injected threads in `csrss.exe`/`wininit.exe`.
- **Potential false-positive risk:** **Low–moderate.** Wait: a threat actor abusing process injection into `csrss.exe` or `wininit.exe` would typically introduce unexpected modules/`UNKNOWN(` frames in `CallTrace`, so matching known DLL frames minimizes blind spots.
- **Suggested severity:** `3` (or `0` if suppressing routine baseline alerts from `alerts.json`).
- **Suggested MITRE mapping:** None (expected OS behavior).

---

## Proposal 2 — Escalate `taskmgr.exe` / System Binary LSASS Access with `dbgcore.DLL` / `dbghelp.dll` / `comsvcs.dll`

- **Existing behavior:** Rule `100114` (level `7`, no MITRE ID) groups all `taskmgr.exe` `0x1fffff`/`0x1410` LSASS accesses together — treating UI browsing (`RID 204850`, `205111`) identically to an actual Task Manager memory dump (`RID 205113`).
- **Problem identified:** `RID 205113` (`taskmgr.exe` → `lsass.exe`, `0x1fffff`) contains `dbgcore.DLL` in `CallTrace` and is immediately followed by `EID 11` `RID 205112` creating `lsass (2).DMP`. Leaving it at level `7` without `T1003.001` under-classifies a real credential dump (**Potential Miss**).
- **Proposed matching conditions (new child rule `100117`):**
  ```xml
  <rule id="100117" level="12">
    <if_sid>100114</if_sid>
    <field name="win.eventdata.callTrace" type="pcre2">(?i)(dbgcore|dbghelp|comsvcs)\.dll</field>
    <description>Sysmon Replay - Event 10: Memory dump DLL in CallTrace during LSASS access by $(win.eventdata.sourceImage)</description>
    <mitre>
      <id>T1003.001</id>
    </mitre>
    <group>sysmon_replay_lsass_suspicious,credential_access,</group>
  </rule>
  ```
- **Expected benefit:** Cleanly separates Task Manager UI inspection (level `7` review) from an actual Task Manager memory dump (level `12`, `T1003.001`), and also catches `comsvcs.dll`/`dbgcore.DLL` abused inside any other allowlisted OS binary.
- **Potential false-positive risk:** **Low.** Authorized IT admins occasionally create manual dumps of `lsass.exe` during incident response or Microsoft support troubleshooting, which legitimately warrants investigation.
- **Suggested severity:** `12`.
- **Suggested MITRE mapping:** `T1003.001`.

---

## Proposal 3 — Add Broad High-Risk `GrantedAccess` Mask Coverage to `100115` / `100114`

- **Existing behavior:** Rules `100114` and `100115` check exact string match `^0x(1fffff|1410|1010|1438|143a|40)$`.
- **Problem identified:** Attack tools frequently request variants like `0x101410` (observed once in this dataset on a non-LSASS target), `0x1038`, `0x1f0fff`, `0x1f1fff`, `0x1f2fff`, or `0x1f3fff` (all containing `PROCESS_VM_READ` `0x0010` or `PROCESS_DUP_HANDLE` `0x0040`). Exact enumeration can be trivially bypassed by adding/removing a flag bit.
- **Proposed matching conditions:** Expand the regex to cover well-known LSASS read/dump masks:
  `(?i)^0x(1fffff|1f[0-3]fff|101410|143a|1438|1410|1038|1010|0040|40|0010|10)$`
  *(Long-term alternative: perform exact bitwise `(mask & 0x0010)` evaluation inside the Python SOAR enrichment layer in Phase 4, since Wazuh rule regexes cannot do integer bitmask math.)*
- **Expected benefit:** Harder to evade with minor access-flag tweaks.
- **Potential false-positive risk:** **Low–moderate** if a benign tool requests e.g. `0x101410` against LSASS; keep paired with `SourceImage` allowlisting/CallTrace context.
- **Suggested severity:** Keep `12` (`100115`) / `7` (`100114`).
- **Suggested MITRE mapping:** `T1003.001`.

---

## Proposal 4 — Lower Alert Noise for Routine Baseline Rule `100113` (and `taskmgr.exe` Low-Privilege Access)

- **Existing behavior:** Rule `100113` is level `3` (`sysmon_replay_lsass_routine`), matching the manager's `<log_alert_level>3</log_alert_level>`. In addition, `taskmgr.exe` with `0x1000`/`0x1400` (`RID 204847–204849`) falls through to parent `100112` (level `3`).
- **Problem identified:** Across 7,960 events, **106 of 200 alerts (53%)** are routine low-severity LSASS reads (`103` from `100113` + `3` from `100112`). In larger captures or production replays, this clutters alert queues and SQLite storage.
- **Proposed matching conditions:**
  - Include `taskmgr` in `100113`'s routine low-privilege mask list (`0x1000|0x1400`).
  - Decide based on project goals: keep `100113` at level `3` for academic visibility of "baseline vs detection," **OR** drop `100113` to level `0` (or `2`) so only anomalous/reviewable events enter `alerts.json` while keeping raw telemetry archived if needed.
- **Expected benefit:** Cleaner signal-to-noise ratio in Wazuh Dashboard and the SOAR alert triage queue.
- **Potential false-positive risk:** Dropping `100113` to `0` reduces visibility into baseline LSASS access volume if you later want anomaly-detection baselines.
- **Suggested severity:** `0` (quiet) or `3` (academic visibility — recommended to keep `3` only if SOAR UI defaults to `level >= 7`).
- **Suggested MITRE mapping:** None.

---

## Proposal 5 — Add Context/Review Tier for Non-`dbgcore` PowerShell LSASS `0x1410` (`RID 1122`)

- **Existing behavior:** Rule `100115` fires **level `12` (`T1003.001`)** on `RID 1122` (`powershell.exe` → `lsass.exe`, `0x1410`, `CallTrace` shows `System.ni.dll` + `UNKNOWN(...)`, right after boot at `15:51:16`, before Atomic Red Team execution begins).
- **Problem identified:** Although PowerShell **can** dump LSASS (e.g., via `comsvcs.dll`, `MiniDumpWriteDump`, or reflective modules), `RID 1122` lacks `dbgcore.DLL`/`comsvcs.dll` and shows only standard `.NET` `System.ni.dll` frames. Auto-classifying it as confirmed high-severity credential dumping risks false positives in environments running PowerShell monitoring scripts.
- **Proposed matching conditions:** Do **not** blindly suppress `powershell.exe`! Instead, split `100115` into:
  - Level `12` (`T1003.001`) when `dbgcore`/`dbghelp`/`comsvcs` is in `CallTrace` **OR** `GrantedAccess` includes write/all-access (`0x1fffff`) **OR** `SourceImage` is in unusual paths (`\Temp\`, `\Users\`, `\AtomicRedTeam\`).
  - Level `8` ("analyst review — LSASS read by interpreter/PowerShell without dump DLL") when `powershell.exe` requests only `0x1410` via `.NET` without dump DLLs.
- **Expected benefit:** Preserves detection sensitivity for PowerShell-based reads while reducing high-severity alert fatigue.
- **Potential false-positive risk:** **Low** (still alerts at level `8`, just below critical pager severity `12`).
- **Suggested severity:** `8` (review) vs `12` (confirmed dump indicators).
- **Suggested MITRE mapping:** `T1003.001`.

---

## Proposal 6 — Add Event ID 1 (`ProcessCreate`) Detection Rules for Credential Dumping Tools & Offline Extraction

- **Existing behavior:** All `421` Event ID 1 events stop at rule `100100` (level `0` — completely silent).
- **Problem identified:**
  - `mimikatz.exe "sekurlsa::minidump %tmp%\lsass.DMP" "sekurlsa::logonpasswords full"` (`RID 5581`) reads an offline dump file and **never triggers EID 10**.
  - `pypykatz live lsa` (`RID 5608`) appears **only** in EID 1 in this dataset.
  - Direct command-line evidence (`procdump -ma lsass.exe`, `notprocdump -ma lsass.exe`, `wce.exe -o`, `rundll32.exe comsvcs.dll MiniDump`, `Outflank-Dumpert.exe`) is lost without EID 1 rules.
  - `C:\Users\Public\splunkd.exe -socket ... -contact tcp` (`RID 1141`, Attack Range/Caldera Sandcat masquerade) is completely unalerted.
- **Proposed matching conditions (IDs `100130–100139`):**
  - `100130` (lvl `0`): Event ID 1 grouping (`sysmon_replay_eid1`).
  - `100132` (lvl `12`, `T1003.001`): `CommandLine` matching `(?i)(comsvcs\.dll.*minidump|sekurlsa::|lsass\.exe.*-ma|-ma.*lsass|pypykatz\s+(live|lsa|registry))`.
  - `100133` (lvl `10`, `T1003.001`): `Image` or `OriginalFileName` matching known credential-dump binaries (`procdump`, `mimikatz`, `wce.exe`, `dumpert`). *(Keep secondary to behavior-based rules so renamed binaries like `notprocdump64.exe` are still caught by `100132` and `100115`!)*
  - `100134` (lvl `7`, `T1059.001`): PowerShell with `-EncodedCommand` / `-enc` (note: high noise — `55` events in this lab dataset; tune or use for enrichment/correlation).
  - `100135` (lvl `10`, `T1036.005` / `T1105`): Executables launched from `C:\Users\Public\` (catches `RID 1141`).
- **Expected benefit:** Closes the offline-extraction blind spot (Mimikatz minidump) and enriches LSASS incidents with full command-line context.
- **Potential false-positive risk:** Moderate for `100134` (`-EncodedCommand` is widely used by automation); low for `100132` and `100135`.
- **Suggested severity:** `7–12` depending on specificity.
- **Suggested MITRE mapping:** `T1003.001`, `T1059.001`, `T1036.005`.

---

## Proposal 7 — Add Event ID 11 (`FileCreate`) Rules for LSASS Memory Dump Artifacts

- **Existing behavior:** All `382` Event ID 11 events stop at rule `100100` (level `0`).
- **Problem identified:** `6` explicit LSASS memory dump files are created in this dataset (`lsass_dump.dmp`×3, `lsass-comsvcs.dmp`, `dumpert.dmp`, `lsass (2).DMP`) with zero alerts.
- **Proposed matching conditions (IDs `100140–100142`):**
  - `100140` (lvl `0`): Event ID 11 grouping.
  - `100142` (lvl `10`, `T1003.001`): `TargetFilename` matching `(?i)(lsass.*|dumpert.*)\.dmp$`.
- **Expected benefit:** Confirms a dump attempt **actually wrote output to disk**, significantly raising analyst confidence during triage and SOAR incident correlation.
- **Potential false-positive risk:** Low (rarely occurs outside credential dumping or intentional admin debugging dumps).
- **Suggested severity:** `10`.
- **Suggested MITRE mapping:** `T1003.001`.

---

## Proposal 8 — Add Event ID 13 (`RegistryValueSet`) Rules for `WCESERVICE` & `ProcDump\EulaAccepted`

- **Existing behavior:** All `59` Event ID 13 events stop at rule `100100` (level `0`).
- **Problem identified:** Key supporting artifacts are unalerted:
  - `HKLM\System\CurrentControlSet\Services\WCESERVICE\ImagePath` → `AppData\Local\Temp\644c305e...exe -S` (`RID 5146`) and `Start` changes (`RID 5145`, `5346`).
  - `HKU\...\SOFTWARE\Sysinternals\ProcDump\EulaAccepted` (`RID 5416`, `5432`, `180181`, `180192`, `180231`, `180242`).
- **Proposed matching conditions (IDs `100150–100152`):**
  - `100150` (lvl `0`): Event ID 13 grouping.
  - `100151` (lvl `8`, `T1003.001` / `T1543.003`): Service `ImagePath` set to a binary under `\Temp\` or `\Users\Public\`, or explicit `WCESERVICE` key.
  - `100152` (lvl `5`): `Sysinternals\ProcDump\EulaAccepted` written (useful low/medium corroboration even if ProcDump is renamed to `notprocdump64.exe`!).
- **Expected benefit:** Catches renamed ProcDump via Sysinternals registry footprint and links the WCE service binary back to service installation.
- **Potential false-positive risk:** Low for `100151` (Temp-backed Windows services are rare outside installers/malware); low–medium for `100152` if IT legitimately uses ProcDump.
- **Suggested severity:** `5–8`.
- **Suggested MITRE mapping:** `T1003.001`, `T1543.003`.

---

## Proposal 9 — Handle Alert Flooding in Phase 4 SOAR Incident Correlation (Not via Blind Wazuh Suppression)

- **Existing behavior:** One single WCE execution (`644c305e-30f4-470b-b616-d924c3206d1d.exe`, `SourceProcessGUID={D28789B6-7CDA-5FA1-0D01-000000008801}`) generates **`38` alerts from `100115` + `37` alerts from `100122` = `75` level-12 alerts** (84% of all high-severity alerts in the entire dataset!).
- **Problem identified:** Overwhelming analyst queues with 75 separate tickets for a single process run causes alert fatigue.
- **Proposed approach:**
  - Keep individual Wazuh alerts preserved as evidence (or optionally add a Wazuh `frequency`/`timeframe` summary rule only if desired).
  - **Better in Phase 4 SOAR:** Group alerts into **one incident** by `(source_computer, source_process_guid)` or `(source_computer, source_image, time_window)` so analysts investigate 1 WCE incident backed by 75 linked evidence alerts.
- **Expected benefit:** Zero loss of forensic evidence while turning 89 high-severity alerts into ~6–7 actionable incidents.
- **Potential false-positive risk:** None (preserves all evidence).
- **Suggested severity:** N/A (correlation layer).
- **Suggested MITRE mapping:** N/A.

---

## Proposal 10 — Optional Rule Coverage for Non-T1003.001 High-Signal Events (`EID 3` / `EID 4` / `EID 16`)

- **Existing behavior:** `EID 3` (`31`), `EID 4` (`2`), and `EID 16` (`1`) stop at `100100` (level `0`).
- **Observations:**
  - `EID 3` includes `C:\Users\Public\splunkd.exe -> tcp://10.0.1.12:7010` (unrelated Caldera C2 traffic in the lab capture).
  - `EID 4` (`State='Started'`) and `EID 16` (config load) are benign in this dataset; however, in real monitoring, `EID 4` with `State='Stopped'` signals defense evasion (`T1562.001`).
- **Suggested future rule:** Add a rule for `EID 4` `State='Stopped'` (lvl `10`, `T1562.001`) and `EID 3` outbound connections from `\Users\Public\` (lvl `8`). Leave routine DNS (`EID 22`), driver loads (`EID 6`, all validly signed here), and WMIADAP cleanup (`EID 12`) at level `0`.
