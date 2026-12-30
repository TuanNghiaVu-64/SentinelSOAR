# Phase 3.6A — Controlled Live Deployment & Verification Report

## 1. Deployment & Rollback Integrity

| Item | Path / Value | SHA-256 Hash |
|---|---|---|
| Previous live rules (verified before deploy) | `/var/ossec/etc/rules/local_sysmon_replay_rules.xml` | `4c7ff0479d48ba2d77e4294156c467ef9e655946b6d137e1dcbf23d6877ae1a0` |
| Prior Phase 3.6 backup (preserved) | `backups/local_sysmon_replay_rules.xml.bak.20261230_014006` | `4c7ff0479d48ba2d77e4294156c467ef9e655946b6d137e1dcbf23d6877ae1a0` |
| **Fresh Phase 3.6A backup (created from live)** | `backups/live_local_sysmon_replay_rules.xml.bak.20261230_015321` | `4c7ff0479d48ba2d77e4294156c467ef9e655946b6d137e1dcbf23d6877ae1a0` |
| Candidate rules source | [phase3_6_rules_candidate.xml](../wazuh/rules/phase3_6_rules_candidate.xml) | `b8a7255bf59d21406cfd6dcf290a6ee17ca44f0b3449b2eca500259d8239ca14` |
| **Deployed live rules** | `/var/ossec/etc/rules/local_sysmon_replay_rules.xml` (`root:wazuh`, `0660`) | `b8a7255bf59d21406cfd6dcf290a6ee17ca44f0b3449b2eca500259d8239ca14` |
| Stock `local_rules.xml` (untouched) | `/var/ossec/etc/rules/local_rules.xml` | `991dc926bd2e3aec88bd79be1c8b458777f64f489b3e6524e682ac33620425f4` |
| Local SQLite DB `data/soar.db` (untouched) | Before & after identical | `0e2690ea085a1ea594312c1674dbb009cb0da61ef6513cb0c6a483d942f2040c` |

- **Rollback status:** **Not required.** All validation, health, and live verification checks passed cleanly.

## 2. Validation, Restart & Health Checks

| Check | Result | Evidence |
|---|---|---|
| XML well-formed & IDs unique | **PASS** | `19` rules, `0` duplicates, all IDs in `100100–100199` |
| `wazuh-analysisd -t` syntax check | **PASS** | Exited `0` (`ANALYSISD_TEST_OK`) |
| Wazuh Manager restart | **PASS** | `wazuh-control restart` completed in `13s`; all daemons running (`analysisd`, `remoted`, `logcollector`, `monitord`, `modulesd`, `apid`, `authd`, `db`, `execd`, `syscheckd`) |
| Rule-load errors in `ossec.log` | **PASS** | `0` errors/warnings referencing `1001xx` or `local_sysmon_replay_rules.xml` |
| Windows Agent status | **PASS** | ID `001`, Name `GooningMachine`, Status **`Active`** (`ossec.conf` unchanged) |
| Wazuh Indexer TLS health | **PASS** | `cluster_name: "wazuh-cluster"`, `version: "7.10.2"`, `tls_verified: true`, `tls_server_name: "wazuh.indexer"` |
| Pre-existing Phase 2 alerts | **PASS** | All `3` (`RID 924`, `5435`, `5249`) remained intact before and after batch replay |

## 3. Controlled Live Test Batch (16 Events Across 7 Categories)

Appended via Python shared-handle append to `ingest/sysmon_replay.jsonl` (`5,085` → `38,741` bytes) with `soar_replay.test_batch = "phase3_6a"`. Phase 2 events were **not** duplicated, and the full 7,960-event dataset was **not** replayed.

| RID | Category | Host (`computer`) | Expected | Actual Live | MITRE | Result |
|---:|---|---|---|---|---|---|
| `721` | 1. Boot `wininit.exe` LSASS | `win-dc-807.attackrange.local` | `100118` (lvl `3`) | `100118` (lvl `3`) | `[]` | **PASS** |
| `722` | 1. Boot `csrss.exe` LSASS | `win-dc-807.attackrange.local` | `100116` (lvl `3`) | `100116` (lvl `3`) | `[]` | **PASS** |
| `205113` | 2. TaskMgr `dbgcore.DLL` LSASS dump | `win-dc-262.attackrange.local` | `100117` (lvl `12`) | `100117` (lvl `12`) | `['T1003.001']` | **PASS** |
| `1122` | 3. PowerShell LSASS `0x1410` review | `win-dc-807.attackrange.local` | `100119` (lvl `8`) | `100119` (lvl `8`) | `['T1003.001']` | **PASS** |
| `5581` | 4. EID 1 `mimikatz` `sekurlsa::` offline | `win-dc-807.attackrange.local` | `100132` (lvl `12`) | `100132` (lvl `12`) | `['T1003.001']` | **PASS** |
| `5608` | 4. EID 1 `pypykatz live lsa` | `win-dc-807.attackrange.local` | `100132` (lvl `12`) | `100132` (lvl `12`) | `['T1003.001']` | **PASS** |
| `5535` | 4. EID 1 `rundll32 comsvcs MiniDump` | `win-dc-807.attackrange.local` | `100132` (lvl `12`) | `100132` (lvl `12`) | `['T1003.001']` | **PASS** |
| `5118` | 5. EID 1 `wce.exe` binary | `win-dc-807.attackrange.local` | `100133` (lvl `10`) | `100133` (lvl `10`) | `['T1003.001']` | **PASS** |
| `5104` | 5. EID 1 `cmd /c wce.exe -o` wrapper | `win-dc-807.attackrange.local` | `100135` (lvl `8`) | `100135` (lvl `8`) | `['T1003.001']` | **PASS** |
| `96` | 5. EID 1 ordinary PS `-EncodedCommand` | `win-dc-807.attackrange.local` | `100130` (lvl `0`) | **NO_ALERT** | — | **PASS (suppressed)** |
| `205112` | 6. EID 11 TaskMgr `lsass (2).DMP` | `win-dc-262.attackrange.local` | `100142` (lvl `10`) | `100142` (lvl `10`) | `['T1003.001']` | **PASS** |
| `5575` | 6. EID 11 Dumpert `dumpert.dmp` | `win-dc-807.attackrange.local` | `100142` (lvl `10`) | `100142` (lvl `10`) | `['T1003.001']` | **PASS** |
| `180245` | 7. Regression `notprocdump64` LSASS `0x1fffff` | `win-dc-262.attackrange.local` | `100115` (lvl `12`) | `100115` (lvl `12`) | `['T1003.001']` | **PASS** |
| `5232` | 7. Regression EID 8 remote thread LSASS | `win-dc-807.attackrange.local` | `100122` (lvl `12`) | `100122` (lvl `12`) | `['T1003.001', 'T1055']` | **PASS** |
| `204850` | 7. Regression TaskMgr UI `0x1410` review | `win-dc-262.attackrange.local` | `100114` (lvl `7`) | `100114` (lvl `7`) | `[]` | **PASS** |
| `34` | 7. Regression non-LSASS EID 10 | `win-dc-807.attackrange.local` | `100110` (lvl `0`) | **NO_ALERT** | — | **PASS (suppressed)** |

**Summary:** **`16 / 16 PASS`**, **`0` discrepancies**, **`0` regressions** compared to Phase 3.6 offline `wazuh-logtest` expectations.

## 4. Manager, Indexer & Dashboard Verification

- **Manager `alerts.json` (`grep -c 'sysmon_replay'`):** **`17`** (`3` Phase 2 + `14` Phase 3.6A).
- **Wazuh Indexer (`wazuh-alerts-4.x-2026.12.29`, strict TLS):** **`17`** total (`3` Phase 2 + **`14` Phase 3.6A**).
  - Exported live Indexer evidence: [phase3_6a_live_alerts.json](phase3_6a_live_alerts.json)
  - All `14` alert documents preserve original `data.win.system.systemTime` (2020-11-03 / 2021-02-03), `data.win.system.computer` (`win-dc-807.attackrange.local` / `win-dc-262.attackrange.local`), and collecting agent `agent.name="GooningMachine"`.
  - Indexed timestamp `@timestamp` reflects ingestion time (`2026-12-29T18:54:31.936Z` → `18:54:32.116Z`).
- **Wazuh Dashboard:** Not opened via headless shell; verify visually at `https://localhost` → *Discover / Threat Hunting* with filter `data.soar_replay.test_batch : phase3_6a` (time range covering `2026-12-29 18:54 UTC`).
