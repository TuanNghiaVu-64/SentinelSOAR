# Phase 3.6 — Targeted Wazuh Detection Improvements Report

> **Deployment Status:** **OFFLINE CANDIDATE ONLY.** The live Wazuh Manager file (`/var/ossec/etc/rules/local_sysmon_replay_rules.xml`, SHA-256 `4c7ff0479d48ba2d77e4294156c467ef9e655946b6d137e1dcbf23d6877ae1a0`), stock rules, Windows Agent config, `ingest/sysmon_replay.jsonl`, and `data/soar.db` remain **completely untouched**.

---

## 1. Backup & Candidate Artifacts

| Artifact | Path | Notes |
|---|---|---|
| Rules backup | `backups/local_sysmon_replay_rules.xml.bak.20261230_014006` | SHA-256 matches live Manager rules |
| Candidate rules XML | [phase3_6_rules_candidate.xml](../wazuh/rules/phase3_6_rules_candidate.xml) | IDs `100100–100142` (separate from live rules) |
| Before/after JSON | [phase3_6_detection_comparison.json](phase3_6_detection_comparison.json) | Full counts, EID matrix, EID 1/11 alert details |
| Regression CSV | [phase3_6_regression_matrix.csv](phase3_6_regression_matrix.csv) | 33 checks (28 real + 5 synthetic edge cases) |
| Test harness | [test_p36_candidate.py](../scripts/test_p36_candidate.py) | Ephemeral `--rm --network none` Wazuh 4.14.9 sandbox |

## 2. Rules Added or Modified (Proposals 1, 2, 5, 6, 7)

| Rule ID | Parent | Level | MITRE | Purpose |
|---:|---:|---:|---|---|
| `100117` | `100114` | `12` | `T1003.001` | **Proposal 2:** Escalates OS-binary LSASS access when `CallTrace` contains `dbgcore.dll`, `dbghelp.dll`, or `comsvcs.dll` (placed *before* `100116`/`100118` so dump DLLs always win). |
| `100116` | `100114` | `3` | — | **Proposal 1:** Lowers routine `csrss.exe` LSASS registration **only** when `CallTrace` contains `basesrv.DLL+` and `CSRSRV.dll+` and omits dump DLLs / `UNKNOWN(`. |
| `100118` | `100114` | `3` | — | **Proposal 1:** Lowers routine `wininit.exe` boot LSASS handle **only** when `CallTrace` matches `ntdll.dll -> KERNELBASE.dll -> wininit.exe` and omits dump DLLs / `UNKNOWN(`. |
| `100119` | `100115` | `8` | `T1003.001` | **Proposal 5:** Analyst-review tier for `powershell.exe` limited-read masks (`0x1410|0x1010|0x1438|0x143a|0x40`) **without** dump DLLs. `0x1fffff` or dump DLLs stay at level `12` (`100115`). |
| `100130` | `100100` | `0` | — | **Proposal 6:** Event ID 1 (`ProcessCreate`) grouping. |
| `100132` | `100130` | `12` | `T1003.001` | **Proposal 6:** Behavior-based command lines (`sekurlsa::`, `comsvcs.dll` + `MiniDump`, `-ma lsass` / `lsass -ma`, `pypykatz live/lsa/registry`). |
| `100133` | `100130` | `10` | `T1003.001` | **Proposal 6:** Supplementary known credential-dump binaries (`mimikatz`, `procdump(64)`, `Outflank-Dumpert`, `dumpert`, `wce`). |
| `100134` | `100130` | `10` | `T1003.001` | **Proposal 6:** Supplementary PE `OriginalFileName` match (`procdump(64)`, `mimikatz`, `wce`) to catch renamed binaries without `-ma lsass`. |
| `100135` | `100130` | `8` | `T1003.001` | **Proposal 6:** Wrapper/shell invocations of `wce.exe -o` or `Outflank-Dumpert.exe` (excludes `Test-Path`, `Invoke-WebRequest`, `Remove-Item`, `del`). |
| `100140` | `100100` | `0` | — | **Proposal 7:** Event ID 11 (`FileCreate`) grouping. |
| `100142` | `100140` | `10` | `T1003.001` | **Proposal 7:** LSASS/Dumpert memory dump files created on disk (`lsass*.dmp`, `dumpert*.dmp`, case-insensitive). |

*(Existing rules `100100`, `100110`, `100112`, `100113` [lvl 3], `100114`, `100115`, `100120`, and `100122` were preserved without changing their base definitions.)*

## 3. Before vs After Alert Counts (All 7,960 Events via Ephemeral `wazuh-logtest v4.14.9`)

Tested in `37.69s` inside an isolated `--rm --network none` `wazuh/wazuh-manager:4.14.9` container (`wazuh-analysisd -t` passed with 0 errors; `json` decoder matched `7,960 / 7,960`).

### By Severity

| Severity | Phase 3.5 (Before) | Phase 3.6 Candidate (After) | Delta | Explanation |
|---:|---:|---:|---:|---|
| `0` (suppressed) | `7,760` | `7,737` | `-23` | `17` EID 1 + `6` EID 11 newly classified |
| `3` (low/baseline) | `106` | `108` | `+2` | Boot `wininit` (`RID 721`) + `csrss` (`RID 722`) moved from lvl 7 |
| `7` (medium review) | `5` | `2` | `-3` | Only 2 `taskmgr.exe` UI events remain (`RID 204850`, `205111`) |
| `8` (review) | `0` | `4` | `+4` | PowerShell `RID 1122` (from lvl 12) + 3 `100135` wrappers |
| `10` (high) | `0` | `8` | `+8` | `2` EID 100133 (`wce.exe`, `Outflank-Dumpert.exe`) + `6` EID 11 `.dmp` |
| `12` (critical) | `89` | `101` | `+12` | `-1` (`RID 1122`) `+1` (`RID 205113` TaskMgr dump) `+12` (`100132`) |
| **Total Alerts (≥ 3)** | **`200`** | **`223`** | **`+23`** | Net improvement in both recall and precision |

### By Rule ID

| Rule ID | Level | Before | After | Notes |
|---:|---:|---:|---:|---|
| `100100` | `0` | `1,014` | `211` | Remainder is EIDs `3, 4, 5, 6, 12, 13, 16, 22` |
| `100110` | `0` | `6,746` | `6,746` | Non-LSASS EID 10 unchanged |
| `100112` | `3` | `3` | `3` | `taskmgr.exe` `0x1000`/`0x1400` unchanged |
| `100113` | `3` | `103` | `103` | Kept at lvl 3 (Proposal 4 deferred) |
| `100114` | `7` | `5` | `2` | `RID 204850`, `205111` (TaskMgr UI) |
| `100115` | `12` | `52` | `51` | `RID 1122` refined to `100119`; all 51 others intact |
| `100116` | `3` | — | `1` | `RID 722` (`csrss.exe` boot) |
| `100117` | `12` | — | `1` | `RID 205113` (`taskmgr.exe` `dbgcore.DLL` dump) |
| `100118` | `3` | — | `1` | `RID 721` (`wininit.exe` boot) |
| `100119` | `8` | — | `1` | `RID 1122` (`powershell.exe` `0x1410` review) |
| `100122` | `12` | `37` | `37` | EID 8 LSASS remote thread unchanged |
| `100130` | `0` | — | `404` | Ordinary/non-dump EID 1 (incl. 55 `-EncodedCommand`) |
| `100132` | `12` | — | `12` | `mimikatz` offline, `pypykatz`, `comsvcs` (`×2`), `procdump` (`×6`), `notprocdump` (`×2`) |
| `100133` | `10` | — | `2` | `wce.exe` (`RID 5118`), `Outflank-Dumpert.exe` (`RID 5561`) |
| `100134` | `10` | — | `0` | Safety net (both `notprocdump` runs already matched `100132`) |
| `100135` | `8` | — | `3` | `RID 5104`, `5132` (`644c305e...exe` child of `wce.exe`), `5547` |
| `100140` | `0` | — | `376` | Non-dump EID 11 |
| `100142` | `10` | — | `6` | `lsass_dump.dmp` (`×3`), `lsass-comsvcs.dmp`, `dumpert.dmp`, `lsass (2).DMP` |

## 4. Regression Verification Results (`33 / 33 PASS`)

All **28 real-dataset checks** and **5 synthetic guardrail checks** passed (full matrix in [phase3_6_regression_matrix.csv](phase3_6_regression_matrix.csv)):
1. **Task Manager dump (`RID 205113`) escalated to level `12` (`100117`, `T1003.001`)** — **PASS**.
2. **Routine boot `wininit.exe` (`RID 721`) and `csrss.exe` (`RID 722`) lowered to level `3` (`100118` / `100116`)** — **PASS**.
3. **PowerShell LSASS `0x1410` without dump DLL (`RID 1122`) classified as level `8` review (`100119`)** — **PASS**. (Reported separately as **uncertain** — not counted as confirmed credential dumping.)
4. **Mimikatz offline (`RID 5581`), `pypykatz` (`RID 5608`), `comsvcs` (`RID 5477`, `5535`), `procdump` (`×6`), `notprocdump` (`×2`), `wce.exe`, and `Outflank-Dumpert` detected** — **PASS**.
5. **All `6` LSASS/Dumpert `.dmp` file creations (`EID 11`) detected at level `10` (`100142`)** — **PASS**.
6. **Existing Procdump (`RID 5435`) and EID 8 remote thread (`RID 5249`) detections preserved** — **PASS**.
7. **Non-LSASS EID 10 (`6,746` events) remains suppressed at level `0` (`100110`)** — **PASS**.
8. **Ordinary PowerShell `-EncodedCommand` (`RID 96` + synthetic check) remains at level `0` (`100130`)** — **PASS**.
9. **Synthetic guardrails:** `csrss.exe` with `dbgcore.dll` → **`100117` lvl `12`**; `wininit.exe` with `UNKNOWN()` → stays **`100114` lvl `7`**; `powershell.exe` with `0x1fffff` or `comsvcs.dll` → stays **`100115` lvl `12`**.

## 5. False-Positive, Missed-Detection & Known-Limitation Notes

- **Uncertain cases (not counted as true positives):** `RID 1122` (`powershell.exe` `0x1410`, level `8` review) and `RID 204850`/`205111` (`taskmgr.exe` UI pre-dump, level `7` review).
- **Interesting observation on `RID 5132`:** `644c305e-30f4-470b-b616-d924c3206d1d.exe` inherited `wce.exe -o ...` as its `CommandLine` from `wce.exe` (`RID 5118`), so it matched `100135` (lvl `8`) instead of `100133` (lvl `10`). That's expected and harmless since the same process triggers `100115` and `100122` (lvl `12`).
- **Remaining unalerted items (intentionally deferred):**
  - `C:\Users\Public\splunkd.exe` (`RID 1141`, unrelated Caldera masquerade — deferred to Proposal 10).
  - `EID 13` `WCESERVICE\ImagePath` and `ProcDump\EulaAccepted` (deferred to Proposal 8).
  - Non-standard `GrantedAccess` masks like `0x101410` (deferred to Proposal 3 / Python bitwise evaluation).
  - Alert burst of `75` level-12 alerts from one WCE process run (deferred to Proposal 9 / Phase 4 SOAR correlation).
  - `103` level-3 routine alerts from `100113` (kept for academic visibility per Proposal 4 deferral).

## 6. Deferred Future Proposals
- **Proposal 3:** Broad `GrantedAccess` expansion / bitwise integer flag checks in Python enrichment.
- **Proposal 4:** Lowering baseline rule `100113` from level `3` to `0`.
- **Proposal 8:** Event ID 13 registry detection (`WCESERVICE`, `Sysinternals\ProcDump\EulaAccepted`).
- **Proposal 9:** Phase 4 SOAR incident correlation grouping related alerts by host/process GUID/time window.
- **Proposal 10:** Additional Event ID coverage (`EID 3` outbound from `\Users\Public\`, `EID 4` `State=Stopped`).
