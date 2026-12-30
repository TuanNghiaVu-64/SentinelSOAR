# Phase 2 Controlled Integration Test Report (3 Events)

## 1. Windows Agent Configuration & Backup
- **Agent:** ID `001`, Name `GooningMachine`, Version `Wazuh v4.14.9` (Status: `Active`)
- **Config file:** `C:\Program Files (x86)\ossec-agent\ossec.conf`
- **Backup created before editing:** `C:\Projects\wazuh-soar\backups\ossec.conf.bak.20261229_155636`
- **Helper script:** [configure_agent_localfile.ps1](../scripts/configure_agent_localfile.ps1) (preserved all existing blocks, validated XML before saving, restarted `WazuhSvc`, auto-rollback on error)
- **Block appended before `</ossec_config>`:**
  ```xml
  <!-- SOAR Phase 2: Historical Sysmon JSONL replay (separate from live eventchannel) -->
  <localfile>
    <log_format>json</log_format>
    <location>C:\Projects\wazuh-soar\ingest\sysmon_replay.jsonl</location>
  </localfile>
  ```

## 2. Custom Wazuh Detection Rules
- **Repository copy:** [local_sysmon_replay_rules.xml](../wazuh/rules/local_sysmon_replay_rules.xml)
- **Manager path:** `/var/ossec/etc/rules/local_sysmon_replay_rules.xml` (`root:wazuh`, `0660`)
- **Stock rules/decoders modified:** None (`local_rules.xml` untouched)
- **Syntax validation:** `/var/ossec/bin/wazuh-analysisd -t` exited `0`
- **PCRE2 fix caught during testing:** Single-backslash paths in decoded JSON required `\\` (not `\\\\`) in PCRE2 regexes inside XML rules.

| Rule ID | Level | Purpose | MITRE |
|---:|---:|---|---|
| `100100` | `0` | Base grouping: `decoded_as: json`, Sysmon channel + provider | — |
| `100110` | `0` | Event ID 10 (`ProcessAccess`) grouping | — |
| `100112` | `3` | Event ID 10 targeting `lsass.exe` (baseline) | — |
| `100113` | `3` | Routine OS LSASS access (`svchost`/`services`/`wininit`/`csrss`, limited mask) | — |
| `100114` | `7` | Dual-use/elevated OS binary LSASS access (`0x1fffff`/`0x1410`/etc.) — review | — |
| `100115` | `12` | Suspicious non-routine LSASS access (`0x1fffff`/`0x1410`/etc.) | `T1003.001` |
| `100120` | `0` | Event ID 8 (`CreateRemoteThread`) grouping | — |
| `100122` | `12` | Event ID 8 targeting `lsass.exe` | `T1003.001`, `T1055` |

## 3. `wazuh-logtest v4.14.9` Verification (Pre-Replay)
All 3 test events plus 2 boundary/negative events were tested with `wazuh-logtest`:

| Event | EID | RID | Source → Target | Access | Rule | Level | Alert? |
|---|---:|---:|---|---|---|---|---|
| Benign LSASS EID 10 | 10 | 924 | `svchost.exe` → `lsass.exe` | `0x1400` | `100113` | `3` | Yes (routine) |
| Suspicious LSASS EID 10 | 10 | 5435 | `procdump64.exe` → `lsass.exe` | `0x1fffff` | `100115` | `12` | Yes (`T1003.001`) |
| LSASS CreateRemoteThread | 8 | 5249 | `Temp\644c305e...exe` → `lsass.exe` | N/A | `100122` | `12` | Yes (`T1003.001`, `T1055`) |
| Negative: non-LSASS EID 10 | 10 | 34 | `svchost.exe` → `sysmon64.exe` | `0x1400` | `100110` | `0` | **No** |
| Boundary: dual-use `taskmgr.exe` | 10 | 205113 | `taskmgr.exe` → `lsass.exe` | `0x1fffff` | `100114` | `7` | Yes (review) |

## 4. End-to-End Ingestion Verification (3 Events Only)
- **Windows agent file-sharing observation:** PowerShell 5.1 `Add-Content` raised an `IOException` because `WazuhSvc` held an open handle on `sysmon_replay.jsonl`. Appending with Python `open(..., "a", encoding="utf-8", newline="\n")` succeeded cleanly while `WazuhSvc` monitored the file (`5,085` bytes, 3 JSONL records).
- **Manager `alerts.json` count (`grep -c 'sysmon_replay'`):** **`3`**
- **Wazuh Indexer hit count (`rule.groups: sysmon_replay`):** **`3`** in index `wazuh-alerts-4.x-2026.12.29` (TLS-verified via `/etc/ssl/root-ca.pem`)
- **Dropped or duplicate alerts:** **`0`**
- **Exported evidence:**
  - Manager alerts: [phase2_exported_alerts.json](phase2_exported_alerts.json)
  - Indexer alert documents: [phase2_indexer_alerts.json](phase2_indexer_alerts.json)
- **Dashboard query to visually inspect:** Open Wazuh Dashboard → *Threat Hunting / Discover* → filter `rule.groups : sysmon_replay` (time picker covering `2026-12-29`).

## 5. Timestamp Comparison (Empirical Evidence)

| Rule | RID | Original Sysmon `systemTime` | Replay `replayed_at` (UTC) | Manager `timestamp` | Indexer `@timestamp` |
|---:|---:|---|---|---|---|
| `100113` | `924` | `2020-11-03T15:51:15.999345100Z` | `2026-12-29T08:53:49.613186+00:00` | `2026-12-29T08:57:16.102+0000` | `2026-12-29T08:57:16.102Z` |
| `100115` | `5435` | `2020-11-03T15:52:59.465511400Z` | `2026-12-29T08:53:49.613186+00:00` | `2026-12-29T08:57:16.102+0000` | `2026-12-29T08:57:16.102Z` |
| `100122` | `5249` | `2020-11-03T15:52:58.986208900Z` | `2026-12-29T08:53:49.613186+00:00` | `2026-12-29T08:57:16.116+0000` | `2026-12-29T08:57:16.116Z` |

**Key finding:** `@timestamp` and `timestamp` reflect **2026-12-29 ingestion time** (~6 years after the event occurred). The true attack time is preserved inside `data.win.system.systemTime` (and `data.win.eventdata.utcTime`). The SOAR app in Phase 3–4 must display both and allow sorting by original event time.

## 6. Observed Transformations & Distinctions from Native EventChannel
1. **Host identity:** `agent.name` is `GooningMachine` (the collecting Windows agent) and `agent.id` is `001`. The original Attack Range victim hostname (`win-dc-807.attackrange.local`) is preserved at `data.win.system.computer`.
2. **Type coercion by Wazuh `JSON_Decoder`:** JSON integers and booleans under `data.soar_replay` were coerced to strings in alerts (`start_line: "5262"`, `end_line: "5262"`, `is_multiline: "false"`). Phase 3's normalizer should parse these types cleanly if needed.
3. **Not native `eventchannel`:** `decoder.name` is `"json"` (not `"windows_eventchannel"`), so detection uses custom rules `100100–100122` instead of stock rules `60000+` / `92900`.
4. **Parallel rule evaluation order:** `RID 5435` (`100115`) and `RID 924` (`100113`) arrived at the exact same millisecond (`08:57:16.102+0000`) and were emitted in reversed order relative to the input file.
5. **Raw XML omitted from JSONL payload:** Kept compact in `ingest/sysmon_replay.jsonl`; original evidence remains traceable via `data.soar_replay.fingerprint` and `start_line`/`end_line` (or `--include-raw-xml`).
6. **File-share behavior on Windows:** Future replay runs must append using Python (shared access) rather than PowerShell 5.1 `Add-Content` (exclusive lock) while `WazuhSvc` monitors the file.
