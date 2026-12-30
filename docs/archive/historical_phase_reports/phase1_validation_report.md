# Phase 1 Validation Report & Wazuh 4.14.9 Ingestion Analysis

## 1. Dataset Validation Summary

Source (read-only): `C:\Projects\attack_data\datasets\attack_techniques\T1003.001\atomic_red_team\windows-sysmon.log`
Staging copy SHA-256 (verified byte-for-byte identical): `a1905850598f1e943708c3329190e29c6cb046389c1575cb2afd6369b5f269f1` (`14,235,927` bytes)

| Check | Expected | Actual | Result |
|---|---:|---:|---|
| Total raw lines | 7,974 | 7,974 (0 blank) | PASS |
| Total parsed XML `<Event>` records | 7,960 | 7,960 | PASS |
| Single-line XML records | 7,956 | 7,956 | PASS |
| Multiline XML records | 4 | 4 | PASS |
| Malformed records | 0 | 0 | PASS |
| `<Data Name=...>` field-count mismatches | 0 | 0 | PASS |
| Unique SHA-256 event fingerprints | 7,960 | 7,960 | PASS |
| Event ID 10 targeting `lsass.exe` | 163 | 163 | PASS |
| Providers | `Microsoft-Windows-Sysmon` | `Microsoft-Windows-Sysmon` (7,960) | PASS |
| Channels | `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon/Operational` (7,960) | PASS |

### Computers & Timestamps
- `win-dc-807.attackrange.local`: `7,171` events
- `win-dc-262.attackrange.local`: `789` events
- Timestamp range (`SystemTime`, preserved verbatim): `2020-11-03T15:50:18.511369100Z` to `2021-02-03T21:35:22.178783800Z`
- Chronological order in source file: **`false`** (mixed/descending order; replay adapter sorts by nanosecond UTC key without mutating `SystemTime`).

### Event ID Distribution (`7,960` total)

| Event ID | Count |
|---:|---:|
| 10 | 6,909 |
| 1 | 421 |
| 11 | 382 |
| 22 | 100 |
| 13 | 59 |
| 8 | 37 |
| 3 | 31 |
| 6 | 8 |
| 12 | 8 |
| 4 | 2 |
| 5 | 2 |
| 16 | 1 |

### Multiline `<Event>` Records Handled

| Event ID | EventRecordID | Computer | TimeCreated | Lines | Span | Fields |
|---:|---:|---|---|---|---:|---:|
| 1 | 4263 | `win-dc-807.attackrange.local` | `2020-11-03T15:52:46.845112500Z` | 4248–4254 | 7 | 22 |
| 1 | 4318 | `win-dc-807.attackrange.local` | `2020-11-03T15:52:48.425892300Z` | 4307–4310 | 4 | 22 |
| 1 | 4380 | `win-dc-807.attackrange.local` | `2020-11-03T15:52:50.469842300Z` | 4370–4371 | 2 | 22 |
| 1 | 4437 | `win-dc-807.attackrange.local` | `2020-11-03T15:52:52.443142900Z` | 4428–4432 | 5 | 22 |

### `lsass.exe` Target Summary
- Total events with `TargetImage` containing `lsass.exe`: **`200`**
  - **Event ID 10 (`ProcessAccess`):** **`163`**
  - **Event ID 8 (`CreateRemoteThread`):** **`37`** (additional T1003/injection-relevant signal discovered during validation)

Top Event ID 10 `(SourceImage, GrantedAccess)` pairs targeting `lsass.exe`:
- `C:\Windows\system32\svchost.exe` — `0x1400` (`98`), `0x1000` (`2`), `0x100000` (`1`)
- `C:\Users\ADMINI~1\AppData\Local\Temp\644c305e-30f4-470b-b616-d924c3206d1d.exe` — `0x1fffff` (`38`)
- `C:\AtomicRedTeam\atomics\T1003.001\bin\procdump64.exe` — `0x1fffff` (`4`)
- `C:\AtomicRedTeam\atomics\T1003.001\bin\procdump.exe` — `0x1fffff` (`2`)
- `C:\AtomicRedTeam\atomics\T1003.001\bin\Outflank-Dumpert.exe` — `0x1fffff` (`2`)
- `C:\AtomicRedTeam\atomics\T1003.001\bin\notprocdump64.exe` — `0x1fffff` (`2`)
- `C:\Windows\system32\taskmgr.exe` — `0x1000` (`2`), `0x1fffff` (`2`), `0x1410` (`1`), `0x1400` (`1`)
- `C:\Windows\System32\rundll32.exe` — `0x1fffff` (`1`), `0x1410` (`1`)
- `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` — `0x1410` (`1`)
- `C:\AtomicRedTeam\atomics\T1003.001\bin\notprocdump.exe` — `0x1fffff` (`1`)
- `C:\Windows\system32\services.exe` — `0x1000` (`1`)
- `C:\Windows\system32\wininit.exe` — `0x1000000` (`1`), `0x1fffff` (`1`)
- `C:\Windows\system32\csrss.exe` — `0x1fffff` (`1`)

## 2. Empirical Wazuh 4.14.9 Compatibility Testing (`wazuh-logtest`)

Tested read-only against `single-node-wazuh.manager-1` (`wazuh-logtest v4.14.9`) using real EventRecordID `5435` (`procdump64.exe` → `lsass.exe`, `GrantedAccess=0x1fffff`). No Wazuh rules, decoders, or agent configurations were modified.

### Test A: Raw Sysmon XML (`<localfile><log_format>syslog</log_format>`)
- **Phase 2 (Decoding):** `No decoder matched.`
- **Phase 3 (Rules):** Rule `1002`, level `2` (`Unknown problem somewhere in the system.`, groups: `['syslog', 'errors']`).
- **Conclusion:** Raw XML is unusable through `syslog` log collection; Wazuh has no built-in XML `<Event>` decoder.

### Test B: Wazuh-shaped JSON (`<localfile><log_format>json</log_format>`)
Using our `to_wazuh_json()` output (`win.system.*`, `win.eventdata.*`, plus isolated `soar_replay.*`):
- **Phase 2 (Decoding):** Matched built-in decoder **`json`** (`0006-json_decoders.xml`). **All 29 structured fields decoded cleanly**, including `win.system.channel`, `win.system.computer`, `win.system.eventID`, `win.system.eventRecordID`, `win.system.providerName`, `win.system.systemTime`, `win.eventdata.sourceImage`, `win.eventdata.targetImage`, `win.eventdata.grantedAccess`, and `win.eventdata.callTrace`.
- **Phase 3 (Rules):** Rule `1002`, level `2` (`Unknown problem somewhere in the system.`). Built-in Windows/Sysmon rules **did not fire**.

### Why Built-in Rules Did Not Fire (Two Verified Gaps)
1. **Decoder tag mismatch:** In `/var/ossec/ruleset/rules/0575-win-base_rules.xml`, base rule `60000` requires `<decoded_as>windows_eventchannel</decoded_as>`. Only live Windows Event Channel collection sets that internal decoder tag; file-based JSON ingestion sets `decoded_as: json`.
2. **Access-mask coverage gap:** In `/var/ossec/ruleset/rules/0945-sysmon_id_10.xml`, built-in rule `92900` checks:
   ```xml
   <field name="win.eventdata.grantedAccess" type="pcre2">(?i)(0x1010|0x40)</field>
   ```
   Every LSASS Event ID 10 in this dataset uses `0x1400`, `0x1fffff`, `0x1000`, `0x1410`, `0x1000000`, or `0x100000` — none match `(0x1010|0x40)`.

## 3. Proposed Integration Method (for Phase 2)

**Recommended approach: JSON Lines (`log_format=json`) + dedicated custom ruleset**
- The replay adapter writes `win.system.*` / `win.eventdata.*` JSON Lines (preserving original `systemTime`, field values, and Sysmon structure, with replay metadata isolated under `soar_replay`) to a staging replay file.
- The Windows Wazuh agent monitors that staging file with `<localfile><log_format>json</log_format>...</localfile>` (after backing up `ossec.conf`).
- A **separate** custom rules file on the manager (e.g., `/var/ossec/etc/rules/local_sysmon_replay_rules.xml`, ID range `100100–100199`, never modifying default rules) matches `decoded_as: json` and `win.system.channel: ^Microsoft-Windows-Sysmon/Operational$`.
  - Tiered detection: e.g., Event ID 10 baseline (informational/level 0–3), routine OS LSASS access separated from suspicious access masks (`0x1fffff`, `0x1410`, `0x1010`, `0x40`, etc.) and non-system / suspicious `SourceImage` paths (tagged with MITRE `T1003.001`).

### Evaluated Alternatives
| Option | Verdict | Reason |
|---|---|---|
| Raw XML via `localfile` (`syslog`) | Rejected | Proven `No decoder matched.` in `wazuh-logtest`. |
| Legacy `WinEvtLog:` text emulation | Rejected | Fragile regex format; `0380-windows_decoders.xml` has no Event ID 10 decoder and breaks on multiline commands. |
| Inject into live Windows Event Channel | Rejected | Unsafe/unsupported for Sysmon Operational channel; pollutes real host telemetry with 2020/2021 events. |
| JSON Lines (`log_format=json`) + custom rules | **Recommended** | Preserves exact structure and values, decodes 100% of fields cleanly via built-in `json` decoder, uses documented Wazuh agent collection, and keeps default rules untouched. |

### Limitations to Keep in Mind
- Wazuh assigns its own ingestion timestamp (`@timestamp`) to alerts while the original attack time remains preserved in `data.win.system.systemTime`.
- The Windows agent name (`GooningMachine`) appears as `agent.name`, while the historical dataset host (`win-dc-807.attackrange.local` / `win-dc-262.attackrange.local`) appears in `data.win.system.computer`. Our SOAR normalizer in Phase 3 will clearly surface both!
