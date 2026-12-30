# Phase E2 Implementation Report — Historical Replay Engine API

**Date:** 2026-12-30  
**Project:** `C:\Projects\wazuh-soar`  
**Stack:** Python 3.14 (`.venv`), FastAPI (`version="0.5.0-e2"`), Pydantic v2, SQLite (WAL mode, schema v5), Wazuh 4.14.9 (unchanged)  
**Status:** **COMPLETE — STOPPED for review (Phase E3 not started)**

---

## 1. Objective & Scope

Phase E2 exposes the **Attack Lab — Historical Replay Engine API** under `/api/v1/lab/*`, building directly on Phase 1's XML parser/normalizer and Phase E1's provenance envelope, locked Option A JSONL writer (`ingest/sysmon_replay.jsonl`), and `simulation_runs` / `generated_telemetry` tables.

Strict guardrails maintained:
- **Read-only datasets:** `attack_data` files are never modified; callers cannot pass arbitrary filesystem paths (allowlisted by `dataset_id` from `discover_t1003_datasets()`).
- **No Wazuh changes:** Zero changes to stock/custom Wazuh rules (`100100–100142`), `ossec.conf`, or Docker configuration.
- **No premature expansion:** No E3 synthetic simulation scenarios/endpoints, no E4 asset inventory, no frontend changes, and no full 7,960-event replay.
- **Historical honesty:** Preserves original `win.system.systemTime` and `win.system.computer` verbatim; emits `soar_provenance.mode="historical_replay"` and `synthetic="false"` with `simulated_host` omitted (`None`).

---

## 2. API Endpoints (`/api/v1/lab/*`, All `X-API-Key` Protected)

| Method | Path | Purpose | Status Codes |
|---|---|---|---|
| `GET` | `/api/v1/lab/datasets` | List discovered T1003.001 files; flags non-Sysmon formats `supported=false` | `200`, `401` |
| `GET` | `/api/v1/lab/datasets/{dataset_id}` | Inspect dataset SHA-256, event count, malformed count, Event ID distribution, earliest/latest timestamps | `200`, `401`, `404` |
| `POST` | `/api/v1/lab/replays` | Start controlled background historical replay (defaults: `limit=10`, `speed=0.0`, `max_delay_seconds=1.0`, `sort_chronological=true`, `skip_duplicates=true`) | `202`, `401`, `404`, `422` |
| `POST` | `/api/v1/lab/runs/{run_id}/stop` | Signal active worker thread to stop safely (or mark orphaned `running` record `stopped`) | `200`, `401`, `404`, `409` |
| `GET` | `/api/v1/lab/runs` | List runs with pagination & filters (`run_type`, `status`, `source_ref_id`) incl. `linked_alerts_count` | `200`, `401` |
| `GET` | `/api/v1/lab/runs/{run_id}` | Retrieve single run metadata, counters, config snapshot (incl. `dataset_sha256`), and `linked_alerts_count` | `200`, `401`, `404` |
| `GET` | `/api/v1/lab/runs/{run_id}/telemetry` | Paginated telemetry records emitted by a run (filterable by `delivery_status`) | `200`, `401`, `404` |
| `GET` | `/api/v1/lab/runs/{run_id}/alerts` | Paginated real Wazuh alerts linked to `run_id` via `alerts.run_id` | `200`, `401`, `404` |

---

## 3. Architecture & Data Flow

```text
attack_data (read-only)
  └─▶ discover_t1003_datasets() [allowlist by dataset_id]
        └─▶ POST /api/v1/lab/replays (202 Accepted)
              └─▶ ReplayService daemon thread (per-run threading.Event stop signal)
                    ├─▶ parse_xml_log_file() → optional chronological sort & EID/LSASS filters
                    ├─▶ to_wazuh_json() [preserves original systemTime & computer + soar_replay]
                    ├─▶ build_provenance_envelope(mode="historical_replay", synthetic=False, simulated_host=None)
                    ├─▶ TelemetryDeliveryService.deliver_event() [thread lock + OS file lock + fsync + rollback]
                    │     └─▶ ingest/sysmon_replay.jsonl
                    │           └─▶ Wazuh Agent (GooningMachine) → Manager (rules 100100–100142) → Indexer
                    │                 └─▶ AlertPoller / POST /api/v1/alerts/sync
                    │                       └─▶ alerts (keeps _index::_id identity; populates run_id/source_mode/source_ref_id/event_fingerprint)
                    └─▶ RunRepository.record_telemetry() & finish_run()
```

---

## 4. Files Added & Modified

### Created in Phase E2
- [src/wazuh_soar/api/lab_schemas.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/lab_schemas.py) — Pydantic v2 request/response schemas (`extra="forbid"` on `HistoricalReplayRequest`)
- [src/wazuh_soar/api/replay_service.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/replay_service.py) — `ReplayService` background worker, dataset inspection, stop coordination, SHA-256 snapshotting, and failure tracking
- [src/wazuh_soar/api/routes/lab.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/routes/lab.py) — 8 authenticated `/api/v1/lab/*` endpoints
- [tests/test_phase_e2.py](file:///C:/Projects/wazuh-soar/tests/test_phase_e2.py) — 8 automated API, provenance, duplicate-skip, stop/conflict, and failure-mode tests (temp DB + temp JSONL only)
- [scripts/verify_phase_e2_live.py](file:///C:/Projects/wazuh-soar/scripts/verify_phase_e2_live.py) — controlled 3-event live Wazuh end-to-end verification script using an isolated temp DB copy

### Modified in Phase E2
- [src/wazuh_soar/api/config.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/config.py) — added `SOAR_INGEST_JSONL_PATH` (`ingest_jsonl_path`) and `SOAR_DATASET_ROOT` (`dataset_root`)
- [src/wazuh_soar/api/run_repository.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/run_repository.py) — added `set_planned_events()`, `count_alerts_for_run()`, `list_runs()`, `list_telemetry_paginated()`, `list_alerts_for_run()`, and `linked_alerts_count` on `get_run()`
- [src/wazuh_soar/api/app.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/app.py) — wired `RunRepository`, `ReplayService`, `lab.router`, bumped `version="0.5.0-e2"`
- [README.md](file:///C:/Projects/wazuh-soar/README.md) — updated milestone status, structure tree, and report links

### Small Review Fix Applied During Verification
- In [replay_service.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/replay_service.py), changed `simulated_host=ev.system.computer` to `simulated_host=None` inside `build_provenance_envelope(...)` so historical computer names are never placed under the `simulated_host` provenance key (they remain preserved in `win.system.computer` and `generated_telemetry.source_computer`).

### Working Tree Status (E1 + E2 Uncommitted for Review)
- Modified (E1 + E2): `README.md`, `src/wazuh_soar/api/alert_repository.py`, `src/wazuh_soar/api/app.py`, `src/wazuh_soar/api/config.py`, `src/wazuh_soar/api/database.py`, `src/wazuh_soar/api/routes/alerts.py`, `src/wazuh_soar/api/routes/health.py`, `src/wazuh_soar/api/schemas.py`, `src/wazuh_soar/integration/models.py`, `src/wazuh_soar/integration/normalizer.py`, `src/wazuh_soar/integration/storage.py`, `src/wazuh_soar/normalizer.py`, `tests/test_response_phase4d.py`
- Untracked (E1 + E2): `docs/phase_e1_implementation_report.md`, `docs/phase_e2_implementation_report.md`, `scripts/verify_phase_e1_live.py`, `scripts/verify_phase_e2_live.py`, `src/wazuh_soar/api/lab_schemas.py`, `src/wazuh_soar/api/replay_service.py`, `src/wazuh_soar/api/routes/lab.py`, `src/wazuh_soar/api/run_repository.py`, `src/wazuh_soar/telemetry/`, `tests/test_phase_e1.py`, `tests/test_phase_e2.py`

---

## 5. Automated Test Results

### Backend Suite (`.venv`, Temp DB + Temp JSONL Only)
Command:
```powershell
Set-Location C:\Projects\wazuh-soar
$env:PYTHONPATH = "C:\Projects\wazuh-soar\src"
C:\Projects\wazuh-soar\.venv\Scripts\python.exe -m unittest discover -s tests -v
```
Result: **`Ran 60 tests in 9.879s — OK (skipped=3)`** (`57` passed, `0` failed; `3` skipped are live Indexer TLS env-var tests inside sandbox).

New Phase E2 coverage in [test_phase_e2.py](file:///C:/Projects/wazuh-soar/tests/test_phase_e2.py):
- `test_auth_required_on_all_lab_endpoints` (`401` on missing/wrong `X-API-Key` across all 8 routes)
- `test_dataset_catalog_and_inspection` (3 supported Sysmon XML datasets, non-Sysmon flagged `supported=false`, SHA-256 & Event ID stats, `404` on unknown/traversal IDs)
- `test_replay_validation_rejects_bad_requests` (`404` unknown, `422` unsupported dataset, invalid params, extra `file_path` field rejected)
- `test_end_to_end_replay_provenance_alert_linkage_and_existing_alerts_intact` (read-only SHA-256 verified, verbatim `systemTime`/`computer`, no `simulated_host`, `GET /runs`, `/telemetry`, `/alerts`, `GET /api/v1/alerts?run_id=...&source_mode=historical_replay`, 17 existing alerts retain `NULL` provenance, `health.version == "0.5.0-e2"`)
- `test_duplicate_skipping_within_run` (`skip_duplicates=true` records `delivered_events=2`, `skipped_duplicates=1`)
- `test_stop_run_mid_execution_and_conflict_on_terminal` (`stopped` mid-run with `delivered_events < 5`, `ended_at` set, `409` on second stop, `404` on unknown run)
- `test_stop_interrupted_orphan_run_marks_stopped`
- `test_delivery_partial_and_total_failure_status_tracking` (`partial_failure` and `failed` with exact counters and `error_summary`)

### Frontend Regression Suite
Command: `npm test -- --run` in `C:\Projects\wazuh-soar\frontend`  
Result: **`Test Files 5 passed (5) | Tests 33 passed (33)`**.

---

## 6. Controlled Live End-to-End Verification (Real Wazuh Pipeline)

Pre-flight check:
- `single-node-wazuh.manager-1`, `single-node-wazuh.indexer-1`, `single-node-wazuh.dashboard-1`: all **`Up 13 hours`**
- Agent `001` **`GooningMachine`**: **`Active`**

Executed [scripts/verify_phase_e2_live.py](file:///C:/Projects/wazuh-soar/scripts/verify_phase_e2_live.py) with Indexer credentials injected strictly in memory from `single-node-wazuh.manager-1` (never echoed or written to disk) and strict TLS verification against `root-ca.pem` (`WAZUH_INDEXER_TLS_SERVER_NAME=wazuh.indexer`):
- **Dataset:** `t1003_001_windows_sysmon_creddump` (`windows-sysmon_creddump.log`, `limit=3`, `speed=0`)
- **Run ID:** `RUN-20261229-6C7CFCB5`
- **Delivery:** `3/3` events appended cleanly to `ingest/sysmon_replay.jsonl` (`38,741` → `45,246` bytes, **`+6,505` bytes**); run finished in ~39 ms (`status="completed"`, `failed_events=0`)
- **Indexer Poll (Attempt 1, ~5 s):** `fetched=20`, `inserted=3`, **`linked_to_run=3`**
- **Alert Linkage Verified (`GET /api/v1/lab/runs/RUN-20261229-6C7CFCB5/alerts`):**

| Indexer Alert Identity | Rule | Level | RID | Original `systemTime` | Indexed `@timestamp` | Agent / Source Computer |
|---|---|---:|---|---|---|---|
| `wazuh-alerts-4.x-2026.12.29::hz66w6IBpkEhI5yT77nE` | `100113` | `3` | `40590627` | `2022-01-12T16:25:27.413605500Z` | `2026-12-29T21:35:35.809Z` | `GooningMachine` / `win-dc-137.attackrange.local` |
| `wazuh-alerts-4.x-2026.12.29::iD66w6IBpkEhI5yT77nE` | `100113` | `3` | `40591054` | `2022-01-12T16:25:27.967136500Z` | `2026-12-29T21:35:35.809Z` | `GooningMachine` / `win-dc-137.attackrange.local` |
| `wazuh-alerts-4.x-2026.12.29::iT66w6IBpkEhI5yT77nE` | `100112` | `3` | `40591801` | `2022-01-12T16:25:28.762282400Z` | `2026-12-29T21:35:35.815Z` | `GooningMachine` / `win-dc-137.attackrange.local` |

All 3 linked alerts carried:
- `run_id`: `"RUN-20261229-6C7CFCB5"`
- `source_mode`: `"historical_replay"`
- `source_ref_id`: `"t1003_001_windows_sysmon_creddump"`
- Distinct SHA-256 `event_fingerprint`s while preserving native Wazuh `_index::_id` identity

### Integrity Checks
- **`data/soar.db` untouched:** SHA-256 `BE823611F25BBA453CACA02EF809BF8261EBA8D928F76964D1AABA3AB285A3BD` identical before & after (`17` baseline alerts, `0` test runs; verifier polled into a temporary SQLite copy).
- **Temp DB existing alerts:** `TEMP_DB_EXISTING_ALERTS_NULL_PROVENANCE: 17`.
- **Original `windows-sysmon_creddump.log` untouched:** SHA-256 `a37b69dce32eaff6b5c1fdb4bb9cbea6dec78a4fbd22cd41362ab0e377f075ef` identical before & after.

---

## 7. Known Limitations & Notes

1. **Indexer vs `data/soar.db` alert count:** Because the 3-event live smoke test intentionally traversed the real `ingest/sysmon_replay.jsonl` → Agent → Manager → Indexer pipeline, Wazuh Indexer now stores **`20`** `sysmon_replay` alerts (`17` baseline + `3` from `RUN-20261229-6C7CFCB5`). Live `data/soar.db` remains at **`17`** alerts (`0` test runs) until you choose to run `POST /api/v1/alerts/sync`.
2. **Attributed analyst identity:** As in Phases 4C–4D, `created_by` is an unverified claim recorded alongside backend-verified `auth_principal` (`api_key_client`).
3. **In-process worker threads:** Active replay threads live inside the FastAPI process; a server restart marks no running thread in memory, though `POST /api/v1/lab/runs/{run_id}/stop` safely transitions orphaned `running` rows to `stopped`.
4. **No backend `.env` on disk yet:** Create `C:\Projects\wazuh-soar\.env` from `.env.example` before starting the backend manually for live Indexer sync.
5. **Uncommitted working tree:** E1 and E2 changes remain uncommitted on `main` for review via `git diff`.
6. **Pre-existing harmless warnings:** `StarletteDeprecationWarning` (`httpx` vs `httpx2`) during `TestClient` tests.

---

## 8. Next Step

Phase E2 is complete and verified end-to-end. **Stopped here awaiting your review and explicit approval before starting Phase E3 (Synthetic Attack Simulation Engine & Scenarios).**
