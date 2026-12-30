# Phase E3 Implementation Report — Synthetic Attack Simulation Engine & Scenarios

**Date:** 2026-12-30  
**Project:** `C:\Projects\wazuh-soar`  
**Stack:** Python 3.14 (`.venv`), FastAPI (`version="0.6.0-e3"`), Pydantic v2, SQLite (WAL mode, schema v5), Wazuh 4.14.9 (unchanged)  
**Status:** **COMPLETE — STOPPED for review (Phase E4 not started)**

---

## 1. Objective & Scope

Phase E3 introduces the **Attack Lab — Synthetic Attack Simulation Engine** (`src/wazuh_soar/simulation/`), generating deterministic, Sysmon-shaped JSON telemetry tagged `synthetic_simulation` that exercises the **real existing Wazuh detection pipeline** (`rules 100100–100142`) with **zero Wazuh rule changes** and **zero real endpoint execution**.

Strict safety guarantees:
- **Zero OS command execution:** AST-verified that `src/wazuh_soar/simulation/` never imports `subprocess`, `pty`, or `popen`, and never invokes `os.system` / `execv` / `spawnl`.
- **Explicit synthetic provenance:** Every event carries `soar_provenance.mode="synthetic_simulation"`, `soar_provenance.synthetic="true"`, `run_id`, `source_ref_id`, `event_seq`, `fingerprint`, `emitted_at`, and `simulated_host`. Legacy `soar_replay` is **omitted** from synthetic events.
- **Unique per-run hostnames:** Defaults to `sim-win-<suffix>.lab.local` via `generate_run_hostname(run_id)` to prevent accidental cross-run correlation blending; optional custom `simulated_host` is strictly regex-validated.
- **No premature changes:** Zero DB schema changes beyond E1 (v5), zero Wazuh/Docker/`ossec.conf` changes, zero frontend changes, and no Phase E4 asset inventory yet.

---

## 2. Static Scenario Catalog (4 Scenarios, 10 Total Events)

All 4 scenarios are defined in [scenarios.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/simulation/scenarios.py) and match the live custom Wazuh ruleset verbatim:

| Scenario ID | Name | MITRE | Steps (Event IDs) | Expected Wazuh Rules |
|---|---|---|---|---|
| `syn_lsass_procdump` | LSASS Access & Dump via ProcDump | `T1003.001` | EID `1` → `10` → `11` | `100132` (L12), `100115` (L12), `100142` (L10) |
| `syn_taskmgr_lsass_dump` | Task Manager LSASS Memory Dump Chain | `T1003.001` | EID `10` → `11` | `100117` (L12), `100142` (L10) |
| `syn_lsass_remote_thread` | LSASS Remote Thread Injection | `T1003.001`, `T1055` | EID `10` → `8` | `100115` (L12), `100122` (L12) |
| `syn_creddump_cmdline` | Comsvcs MiniDump & PowerShell LSASS Review Chain | `T1003.001` | EID `1` → `10` → `11` | `100132` (L12), `100119` (L8 review), `100142` (L10) |

---

## 3. API Endpoints Added (All `X-API-Key` Protected)

| Method | Path | Purpose | Status Codes |
|---|---|---|---|
| `GET` | `/api/v1/lab/scenarios` | List the 4 static synthetic scenarios with MITRE tags, counts & synthetic-only notices | `200`, `401` |
| `GET` | `/api/v1/lab/scenarios/{scenario_id}` | Full scenario specification, defaults & step-by-step expected Wazuh rules | `200`, `401`, `404` |
| `POST` | `/api/v1/lab/simulations` | Start controlled background synthetic simulation (optional `simulated_host`, `simulated_user`, `tool_image`, `lsass_pid`, `step_delay_seconds`) | `202`, `401`, `404`, `422` |
| `POST` | `/api/v1/lab/runs/{run_id}/stop` *(updated)* | Dispatches cleanly to `SimulationService` or `ReplayService` based on `run_type` | `200`, `401`, `404`, `409` |

Existing Phase E2 endpoints (`GET /runs`, `GET /runs/{run_id}`, `GET /runs/{run_id}/telemetry`, `GET /runs/{run_id}/alerts`) automatically serve synthetic runs alongside historical replay runs without duplication.

---

## 4. Files Created & Modified

### Created in Phase E3
- [src/wazuh_soar/simulation/__init__.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/simulation/__init__.py) — package exports
- [src/wazuh_soar/simulation/models.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/simulation/models.py) — `ScenarioStepSpec`, `ScenarioDefinition`, `SimulationParameters`, `GeneratedEvent`
- [src/wazuh_soar/simulation/scenarios.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/simulation/scenarios.py) — static catalog of 4 scenarios
- [src/wazuh_soar/simulation/generator.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/simulation/generator.py) — pure-Python deterministic Sysmon-shaped JSON generator with `validate_simulated_host()`
- [src/wazuh_soar/api/simulation_service.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/simulation_service.py) — background worker using `RunRepository` and locked `TelemetryDeliveryService`
- [tests/test_phase_e3.py](file:///C:/Projects/wazuh-soar/tests/test_phase_e3.py) — 9 automated tests (AST safety, auth, catalog, validation, all 4 scenarios, custom params & alert linkage, mid-run stop + `409`, partial failure, determinism)
- [scripts/verify_phase_e3_live.py](file:///C:/Projects/wazuh-soar/scripts/verify_phase_e3_live.py) — `--logtest` (all 10 events across 4 scenarios) & `--live` (end-to-end `syn_lsass_procdump` run into isolated temp DB)

### Modified in Phase E3
- [src/wazuh_soar/api/lab_schemas.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/lab_schemas.py) — added `ScenarioStepSchema`, `ScenarioSummary`, `ScenarioDetail`, `ScenarioListResponse`, `SyntheticSimulationRequest`
- [src/wazuh_soar/api/routes/lab.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/routes/lab.py) — added 3 scenario/simulation routes & updated `stop_run` dispatch
- [src/wazuh_soar/api/app.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/app.py) — wired `SimulationService`, bumped `version="0.6.0-e3"`
- [README.md](file:///C:/Projects/wazuh-soar/README.md) — updated milestone status, structure tree, and report links

---

## 5. Verification Results

### A. Full Python Backend Suite (`.venv`, Temp DB + Temp JSONL Only)
Command: `python -m unittest discover -s tests -v` (`PYTHONPATH=C:\Projects\wazuh-soar\src`)  
Result: **`Ran 69 tests in 5.375s — OK (skipped=3)`** (`66` passed, `0` failed; `3` skipped are live Indexer TLS env-var tests inside sandbox). All 9 new tests in [test_phase_e3.py](file:///C:/Projects/wazuh-soar/tests/test_phase_e3.py) passed.

### B. `wazuh-logtest` Validation — All 4 Scenarios / 10 Events (Non-Destructive)
Command: `python scripts\verify_phase_e3_live.py --logtest`  
Result: **`all_passed: true` (`10/10` exact rule ID, level, and provenance matches)**

| Scenario | Step | EID | Rule ID | Level | Provenance Mode | Synthetic | Generated Host |
|---|---:|---:|---:|---:|---|---|---|
| `syn_lsass_procdump` | 1 | `1` | `100132` | `12` | `synthetic_simulation` | `"true"` | `sim-win-708d73e3.lab.local` |
| `syn_lsass_procdump` | 2 | `10` | `100115` | `12` | `synthetic_simulation` | `"true"` | `sim-win-708d73e3.lab.local` |
| `syn_lsass_procdump` | 3 | `11` | `100142` | `10` | `synthetic_simulation` | `"true"` | `sim-win-708d73e3.lab.local` |
| `syn_taskmgr_lsass_dump` | 1 | `10` | `100117` | `12` | `synthetic_simulation` | `"true"` | `sim-win-a3cd1394.lab.local` |
| `syn_taskmgr_lsass_dump` | 2 | `11` | `100142` | `10` | `synthetic_simulation` | `"true"` | `sim-win-a3cd1394.lab.local` |
| `syn_lsass_remote_thread` | 1 | `10` | `100115` | `12` | `synthetic_simulation` | `"true"` | `sim-win-173e638c.lab.local` |
| `syn_lsass_remote_thread` | 2 | `8` | `100122` | `12` | `synthetic_simulation` | `"true"` | `sim-win-173e638c.lab.local` |
| `syn_creddump_cmdline` | 1 | `1` | `100132` | `12` | `synthetic_simulation` | `"true"` | `sim-win-30fe57c3.lab.local` |
| `syn_creddump_cmdline` | 2 | `10` | `100119` | `8` | `synthetic_simulation` | `"true"` | `sim-win-30fe57c3.lab.local` |
| `syn_creddump_cmdline` | 3 | `11` | `100142` | `10` | `synthetic_simulation` | `"true"` | `sim-win-30fe57c3.lab.local` |

*(Note: `--logtest` parser regex checked double quotes on `mitre.id`, whereas `wazuh-logtest` prints single quotes inside the list; actual MITRE arrays are verified directly from live Wazuh Indexer below.)*

### C. Live End-to-End Verification (`syn_lsass_procdump` → Real Wazuh Pipeline)
Executed `python scripts\verify_phase_e3_live.py --live` with Indexer credentials injected strictly in memory and verified TLS against `root-ca.pem`:
- **Run ID:** `RUN-20261229-535B5A9D`
- **Simulated host:** `sim-win-535b5a9d.lab.local` (cleanly separated from collecting agent `GooningMachine`)
- **Delivery:** `3/3` events written to locked `ingest/sysmon_replay.jsonl` in ~45 ms (`status="completed"`)
- **Indexer Poll (Attempt 1, ~5 s):** `fetched=23`, `inserted=6` (`3` from E2 + `3` from E3 into fresh temp DB copy), **`linked_to_run=3`**

| Indexer Alert Identity | Rule | Level | MITRE | EID | `source_image` → `target_image` | Provenance |
|---|---|---:|---|---|---|---|
| `wazuh-alerts-4.x-2026.12.29::jD6_w6IBpkEhI5yTvrlZ` | `100132` | `12` | `T1003.001` | `1` | `C:\Tools\procdump64.exe` → `null` | `synthetic_simulation` / `syn_lsass_procdump` |
| `wazuh-alerts-4.x-2026.12.29::jT6_w6IBpkEhI5yTvrlZ` | `100115` | `12` | `T1003.001` | `10` | `C:\Tools\procdump64.exe` → `C:\Windows\system32\lsass.exe` | `synthetic_simulation` / `syn_lsass_procdump` |
| `wazuh-alerts-4.x-2026.12.29::jj6_w6IBpkEhI5yTvrlZ` | `100142` | `10` | `T1003.001` | `11` | `C:\Tools\procdump64.exe` → `C:\Temp\lsass.dmp` | `synthetic_simulation` / `syn_lsass_procdump` |

- **`data/soar.db` untouched:** `real_db_unchanged: true` (`17` baseline alerts with `NULL` provenance, `0` test runs).

---

## 6. Known Limitations & Notes

1. **Indexer vs `data/soar.db` count:** Wazuh Indexer now contains **`23`** `sysmon_replay` alerts (`17` baseline + `3` from E2 live check `RUN-20261229-6C7CFCB5` + `3` from E3 live check `RUN-20261229-535B5A9D`), while live `data/soar.db` stays at **`17`** alerts until you explicitly run `POST /api/v1/alerts/sync`.
2. **Fast-forward timestamp offset:** When `step_delay_seconds=0.0`, generated `systemTime` still steps by `+1.0s` per sequence event for clean ordering, so step 2/3 `event_timestamp` (`21:40:51Z`, `21:40:52Z`) can sit ~1–2s ahead of `indexed_timestamp` (`21:40:50Z`). Passing `step_delay_seconds >= 1.0` keeps event and ingestion times aligned in real time.
3. **Synthetic telemetry ≠ real Windows Sysmon kernel telemetry:** Generated JSON exercises SIEM detection rules and SOAR workflows without simulating real Windows ETW drivers or executing attacker commands.
4. **Custom `tool_image` caveat:** On `syn_lsass_procdump` / `syn_lsass_remote_thread`, supplying a routine Windows system binary path (e.g., `C:\Windows\system32\svchost.exe`) intentionally triggers lower-severity rules (`100114`) rather than `100115`, reflecting Wazuh's real rule logic.
5. **Uncommitted working tree:** E1, E2, and E3 changes remain uncommitted on `main` for review via `git diff`.

---

## 7. Next Step

Phase E3 is complete and verified across all 4 scenarios (`10/10` in `wazuh-logtest`) and end-to-end live Wazuh (`3/3` linked alerts). **Stopped here awaiting your review and explicit approval before starting Phase E4 (Simulated Asset Inventory & Response Orchestration Redesign).**
