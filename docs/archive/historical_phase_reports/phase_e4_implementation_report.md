# Phase E4 Implementation Report — Simulated Asset Inventory & Response Orchestration Redesign

**Date:** 2026-12-30  
**Project:** `C:\Projects\wazuh-soar`  
**Stack:** Python 3.14 (`.venv`), FastAPI (`version="0.7.0-e4"`), Pydantic v2, SQLite (WAL mode, schema **v6**), Wazuh 4.14.9 (unchanged)  
**Status:** **COMPLETE — STOPPED for review (Phase E5 not started)**

---

## 1. Objective & Scope

Phase E4 connects Phase 4D's real approval, separation-of-duties, atomic execution lock, and append-only audit workflow to a **simulated asset inventory** in SQLite (`simulated_assets` + append-only `simulated_asset_events`).

Core safety invariants preserved:
- **Zero real endpoint modifications:** Every asset carries a DB-enforced `CHECK (is_simulated = 1)` constraint, and every execution enforces `simulation: true` and `real_endpoint_modified: false`.
- **All Phase 4D safeguards intact:** Static action catalog, `requires_approval=True`, self-approval block (`409 Conflict`), strict `VALID_TRANSITIONS`, `BEGIN IMMEDIATE` atomic claim, and append-only history/approvals/audit triggers.
- **Backward compatibility:** Existing `response_actions` requests with `target_asset_id = null` continue behaving identically to Phase 4D.
- **No Wazuh/Docker/frontend changes:** Zero modifications to Wazuh rules, `ossec.conf`, Docker config, `attack_data`, or `frontend/`.

---

## 2. Database Backup & Migration 6 (`e4_simulated_asset_inventory`)

### Pre-Migration Backup
- Backup path: `C:\Projects\wazuh-soar\backups\soar.db.preE4.bak.20261230_044424` (`356,352` bytes)
- Verified matching SHA-256 before migration:  
  `BE823611F25BBA453CACA02EF809BF8261EBA8D928F76964D1AABA3AB285A3BD`
- Rollback: Stop backend → replace `data/soar.db` with backup (remove any stale `-wal`/`-shm` files) → verify `PRAGMA integrity_check`.

### Additive Schema Changes ([database.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/database.py))
- **`simulated_assets`** — polymorphic inventory (`host`, `user`, `process`, `file`, `ip`), normalized `asset_key`, `scope_key` (`run_id` or `'manual'` so `UNIQUE(asset_type, asset_key, scope_key)` works cleanly when `run_id IS NULL`), `status`, `attributes_json`, `is_simulated = 1` CHECK constraint, + 3 indexes.
- **`simulated_asset_events`** — append-only event ledger with **2 new SQLite triggers** (`trg_simulated_asset_events_no_update`, `trg_simulated_asset_events_no_delete`).
- **Nullable columns added to `response_actions`:** `target_asset_id TEXT`, `run_id TEXT` (+ 2 indexes).

### Live Migration 6 Verification (`scripts/verify_phase_e4_live.py`)
- `schema_version`: **`6`** (re-run idempotently without error)
- `raw_json_unchanged`: **`true`**
- `alerts_null_provenance`: **`17`**
- `response_new_cols_present`: **`true`** (`target_asset_id`, `run_id`)
- `triggers_count`: **`8`** (`6` prior + `2` new on `simulated_asset_events`)
- `table_counts`: `alerts: 17`, `simulation_runs: 0`, `generated_telemetry: 0`, `simulated_assets: 0`, `simulated_asset_events: 0`, `response_actions: 0`, `incidents: 0`
- `health_version`: **`"0.7.0-e4"`**

---

## 3. API Endpoints & Action-to-Asset Effects

### New Simulated Asset Endpoints (`/api/v1/assets`, All `X-API-Key` Protected)
| Method | Path | Purpose | Status Codes |
|---|---|---|---|
| `GET` | `/api/v1/assets` | Paginated inventory with filters (`asset_type`, `status`, `run_id`, `search`) | `200`, `401` |
| `POST` | `/api/v1/assets` | Create a manual simulated asset fixture (no simulation run required) | `201`, `401`, `404`, `409`, `422` |
| `GET` | `/api/v1/assets/{asset_id}` | Asset detail + chronological append-only `events` ledger | `200`, `401`, `404` |

### Response Action Mapping (Executed Atomically Inside `BEGIN IMMEDIATE`)
| Response Action | Required `asset_type` | Resulting Simulated Status |
|---|---|---|
| `isolate_host` | `host` | `isolated` |
| `disable_user` | `user` | `disabled` |
| `terminate_process` | `process` | `terminated` |
| `quarantine_file` | `file` | `quarantined` |
| `block_ip` | `ip` | `blocked` |
| `collect_forensics` | `host` | `forensics_collected` (preserves `isolated` if already isolated) |

- Targeting the wrong `asset_type` fails with **`422 Unprocessable Content`**.
- `response_actions.run_id` automatically inherits `target_asset.run_id` if not explicitly supplied.
- `GET /api/v1/response/requests` now also supports `target_asset_id` and `run_id` query filters.
- Synthetic runs (`SimulationService`) now automatically register their simulated `host`, `user`, `process`, and `file` assets on startup.

---

## 4. Files Created & Modified

### Created in Phase E4
- [src/wazuh_soar/api/asset_schemas.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/asset_schemas.py) — Pydantic v2 schemas (`AssetType`, `AssetStatus`, `AssetCreateRequest`, `AssetEventRecord`, `AssetDetail`, `AssetListResponse`)
- [src/wazuh_soar/api/asset_repository.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/asset_repository.py) — `AssetRepository`, `get_or_create_asset_on_conn()`, `apply_response_effect_on_conn()`, `assert_asset_compatible_for_action_on_conn()`, `register_from_synthetic_events()`
- [src/wazuh_soar/api/routes/assets.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/routes/assets.py) — 3 authenticated `/api/v1/assets` endpoints
- [tests/test_phase_e4.py](file:///C:/Projects/wazuh-soar/tests/test_phase_e4.py) — 7 automated tests (Migration 6, constraints/triggers, auth, manual fixture CRUD, auto-registration + all 6 actions, type mismatch/backward compat, `Barrier` concurrent execution, rollback on asset write failure)
- [scripts/verify_phase_e4_live.py](file:///C:/Projects/wazuh-soar/scripts/verify_phase_e4_live.py) — live Migration 6 idempotency & integrity verification

### Modified in Phase E4
- [src/wazuh_soar/api/database.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/database.py) — Migration 6 + idempotent `_ensure_response_asset_columns()`
- [src/wazuh_soar/api/response_schemas.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/response_schemas.py) — optional `target_asset_id` & `run_id`
- [src/wazuh_soar/api/response_repository.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/response_repository.py) — validation, `run_id` inheritance, filters, and transactional `asset_effect_applier` inside `BEGIN IMMEDIATE`
- [src/wazuh_soar/api/routes/responses.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/routes/responses.py) — pass `target_asset_id`/`run_id`, map `AssetTypeMismatchError` → `422`
- [src/wazuh_soar/api/simulation_service.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/simulation_service.py) — auto-register simulated assets from synthetic events
- [src/wazuh_soar/api/app.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/app.py) — wire `AssetRepository`, mount `assets.router`, bump `version="0.7.0-e4"`
- [README.md](file:///C:/Projects/wazuh-soar/README.md) — updated milestone status, structure tree, and report links

---

## 5. Automated Test Results

Command:
```powershell
Set-Location C:\Projects\wazuh-soar
$env:PYTHONPATH = "C:\Projects\wazuh-soar\src"
C:\Projects\wazuh-soar\.venv\Scripts\python.exe -m unittest discover -s tests -v
```
Result: **`Ran 76 tests in 6.558s — OK (skipped=3)`** (`73` passed, `0` failed; `3` skipped are live Indexer TLS env-var tests inside sandbox).
- All 7 new Phase E4 tests passed:
  - Migration 6 preserves 17 alerts, enforces `is_simulated = 1`, and append-only triggers block `UPDATE`/`DELETE`
  - `401` on all `/api/v1/assets` routes
  - Manual fixture creation without a run, duplicate `409`, missing parent `404`, filtering/search
  - Synthetic run auto-registers `host`, `user`, `process`, and `file`; all 6 response actions mutate state atomically (`collect_forensics` preserves `isolated`, `simulation: true`, `real_endpoint_modified: false`, self-approval blocked `409`, `run_id` inherited, `incident_audit_log` populated)
  - Type mismatch rejected (`422`), missing asset (`404`), and `target_asset_id=null` Phase 4D backward compatibility
  - Concurrent `threading.Barrier(2)` execution updates asset state **exactly once**
  - Injected asset mutation failure rolls back `simulated_assets`, `simulated_asset_events`, `response_actions`, and history cleanly

---

## 6. Known Limitations & Notes

1. **Simulated asset state ≠ real endpoint containment:** SQLite state transitions demonstrate SOAR governance and orchestration safely without touching any real OS host, account, process, file, or firewall.
2. **Attributed actor identity:** Same `X-API-Key` limitation as Phases 4C–4D (`auth_principal` is verified `api_key_client`; `requested_by`/`approver` remain simulated claims).
3. **Asset failure rollback:** When an injected/unexpected DB error occurs inside the final completion transaction after `executing` was committed, the completion transaction rolls back cleanly so `simulated_assets` and `simulated_asset_events` remain unmutated (leaving the response action in `executing` until inspected — matching Phase 4D's intentional fail-closed design).
4. **Uncommitted working tree:** E1–E4 changes remain uncommitted on `main` for review via `git diff`.

---

## 7. Next Step

Phase E4 is complete and verified. **Stopped here awaiting your review and explicit approval before starting Phase E5 (Frontend Shell Evolution & Attack Lab UI).**
