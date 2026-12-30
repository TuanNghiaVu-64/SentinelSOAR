# Phase E1 Implementation Report — Provenance, Locked Delivery Service & Data Foundation

**Date:** 2026-12-30  
**Project:** `C:\Projects\wazuh-soar`  
**Stack:** Python 3.14 (`.venv`), FastAPI, SQLite (WAL mode), Wazuh 4.14.9 (unchanged)  
**Database Schema Version:** **`5`** (`e1_simulation_runs_and_provenance`)  
**Status:** **COMPLETE — STOPPED for review (Phase E2 not started)**

---

## 1. Objective & Scope

Phase E1 implements the foundational infrastructure required for the evolved **Attack Lab + SOC Console** architecture while strictly honoring every approved decision:
- **Option A telemetry delivery:** Single-writer + OS cross-process file lock targeting the existing `ingest/sysmon_replay.jsonl` file — **zero** `ossec.conf` changes, **zero** `WazuhSvc` restarts, **zero** Wazuh rule modifications.
- **Unique per-run simulated hostnames:** `generate_run_hostname(run_id)` produces deterministic `sim-win-<suffix>.lab.local` values per run so events from one run share a hostname and avoid accidental cross-run correlation blending.
- **Local Git baseline:** Initialized `main` branch after hardening `.gitignore` and scanning staged files for secrets.
- **Narrow scope:** No E2 replay API endpoints, no E3 synthetic scenario engine/generator endpoints, no E4 asset inventory, and no frontend changes.

---

## 2. Git Baseline Initialization

1. Hardened [.gitignore](file:///C:/Projects/wazuh-soar/.gitignore) to explicitly exclude:
   - `.env`, `.env.*` (keeping `.env.example`), `*.pem`, `*.key`, `*.crt`, `*.pfx`, `*.p12`
   - `data/`, `*.db`, `*.db-wal`, `*.db-shm`, `*.db-journal`, `*.sqlite*`, `backups/`
   - `.venv/`, `venv/`, `node_modules/`, `frontend/node_modules/`, `frontend/dist/`, `coverage/`, `*.tsbuildinfo`
   - `ingest/*.jsonl`, `ingest/*.jsonl.lock`, `ingest/*.lock`
   - `staging/*` (keeping `staging/.gitkeep`), `attack_data/`, `*.log`
2. Ran `git init -b main` and reviewed every path via `git add -n .`. Confirmed zero `.env`, DBs, WAL/SHM files, virtual envs, `node_modules`, build artifacts, generated JSONL telemetry, or large datasets were staged.
3. Ran secret pattern scan (`git grep --cached -iE ...`) → **no secrets found**.
4. Created initial baseline commit: `chore: baseline commit prior to Phase E1`.

---

## 3. Database Backup, Recovery Check & Migration 5 Results

### Pre-Migration Backup & Recovery Verification
- Backup path: `C:\Projects\wazuh-soar\backups\soar.db.preE1.bak.20261230_042820`
- Live & backup SHA-256 (verified identical):  
  `2BCA38ACBFA3094A00B6F87CB912F7CBD270FA60BD1608776898197C789A6412`
- **Recovery check on restored temporary copy:**
  - `PRAGMA integrity_check`: `"ok"`
  - `schema_version`: `4`
  - `alerts_count`: `17`
- **Rollback procedure:** Stop backend → copy `backups/soar.db.preE1.bak.20261230_042820` over `data/soar.db` (removing any stale `soar.db-wal`/`soar.db-shm`) → verify `PRAGMA integrity_check` and SHA-256.

### Migration 5 (`e1_simulation_runs_and_provenance`)
Applied additively and idempotently in [database.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/database.py):
- Created `simulation_runs` (incl. `simulated_host`, `run_type` `CHECK ('historical_replay'|'synthetic_simulation')`, `status` `CHECK`, `planned_events`, `generated_events`, `delivered_events`, `skipped_duplicates`, `failed_events`, `error_summary`, `started_at`, `ended_at`, `updated_at`) + 3 indexes.
- Created `generated_telemetry` (`UNIQUE(run_id, event_seq)`, `delivery_status` `CHECK ('pending'|'delivered'|'skipped_duplicate'|'failed')`, `event_fingerprint`, `event_timestamp`, `generated_at`, `payload_json`) + 2 indexes.
- Idempotently added 4 **nullable** columns to `alerts` via `_ensure_alert_provenance_columns()`:
  - `run_id TEXT` (unique execution instance)
  - `source_mode TEXT` (`historical_replay` | `synthetic_simulation`)
  - `source_ref_id TEXT` (dataset ID or scenario ID)
  - `event_fingerprint TEXT` (SHA-256 of canonical `win` payload — **never** replaces Indexer `alert_identity` `_index::_id`!)
- Added 3 indexes: `idx_alerts_run_id`, `idx_alerts_source_mode`, `idx_alerts_event_fingerprint`.

### Live Migration 5 Verification (`scripts/verify_phase_e1_live.py`)
- `schema_version`: **`5`** (re-run idempotently without error)
- `new_alert_columns_present`: **`true`**
- `total_alerts`: **`17`**
- `alerts_with_null_provenance`: **`17`** (existing alerts preserved with `NULL` provenance because their historical run origin cannot be established!)
- `raw_json_unchanged`: **`true`** (SHA-256 identical before and after)
- `table_counts`: `simulation_runs: 0`, `generated_telemetry: 0`, `incidents: 0`, `response_actions: 0`
- `health_reported_version`: **`"0.4.0d"`** (fixed previous `"0.4.0a"` mismatch!)

---

## 4. Files Created & Modified

### Created
- [src/wazuh_soar/telemetry/__init__.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/telemetry/__init__.py) — package exports
- [src/wazuh_soar/telemetry/provenance.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/telemetry/provenance.py) — `generate_run_id()`, `generate_run_hostname()`, `compute_event_fingerprint()`, `build_provenance_envelope()`, `extract_provenance_from_alert()` (string-typed scalars matching Wazuh JSON decoder, rejects contradictory/ambiguous provenance)
- [src/wazuh_soar/telemetry/delivery.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/telemetry/delivery.py) — `TelemetryDeliveryService` (in-process `threading.Lock` + Windows `msvcrt.locking` / POSIX `fcntl.flock` cross-process lock, `flush()` + `os.fsync()`, partial-write truncation rollback, unterminated-line protection, duplicate fingerprint skipping)
- [src/wazuh_soar/telemetry/datasets.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/telemetry/datasets.py) — read-only T1003.001 dataset discovery (marks 3 Sysmon XML logs supported, flags non-Sysmon logs unsupported)
- [src/wazuh_soar/api/run_repository.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/run_repository.py) — minimal DB foundation for `simulation_runs` & `generated_telemetry` (no E2 endpoints yet)
- [tests/test_phase_e1.py](file:///C:/Projects/wazuh-soar/tests/test_phase_e1.py) — 8 comprehensive Phase E1 unit, concurrency, cross-process, migration, and normalizer tests
- [scripts/verify_phase_e1_live.py](file:///C:/Projects/wazuh-soar/scripts/verify_phase_e1_live.py) — live Migration 5 & health verification script

### Modified (Minimal, Backward-Compatible)
- [.gitignore](file:///C:/Projects/wazuh-soar/.gitignore) — added WAL/SHM/journal, lock files, `attack_data/`, `frontend/node_modules/`, `frontend/dist/`, `coverage/`, `*.tsbuildinfo`, `*.log`
- [src/wazuh_soar/api/database.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/database.py) — added Migration 5 + idempotent `_ensure_alert_provenance_columns()`
- [src/wazuh_soar/normalizer.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/normalizer.py) — added optional `soar_provenance` parameter to `to_wazuh_json()`
- [src/wazuh_soar/integration/models.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/integration/models.py) — added 4 optional nullable provenance fields to `NormalizedAlert`
- [src/wazuh_soar/integration/normalizer.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/integration/normalizer.py) — added EID 1 (`image`) & EID 11 (`targetFilename`) fallbacks + `extract_provenance_from_alert()`
- [src/wazuh_soar/integration/storage.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/integration/storage.py) — added `PRAGMA busy_timeout=5000;`, 4 nullable provenance columns, idempotent column check, and `INSERT OR IGNORE` / `_row_to_dict` mapping
- [src/wazuh_soar/api/schemas.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/schemas.py) — exposed optional `run_id`, `source_mode`, `source_ref_id`, `event_fingerprint` on `AlertSummary`
- [src/wazuh_soar/api/alert_repository.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/alert_repository.py) — added `run_id` & `source_mode` filters + row mapping
- [src/wazuh_soar/api/routes/alerts.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/routes/alerts.py) — exposed optional `run_id` & `source_mode` query params
- [src/wazuh_soar/api/routes/health.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/routes/health.py) — passed `version=request.app.version` (`0.4.0d`)
- [tests/test_response_phase4d.py](file:///C:/Projects/wazuh-soar/tests/test_response_phase4d.py) — relaxed schema check from `== 4` to `>= 4`
- [README.md](file:///C:/Projects/wazuh-soar/README.md) — updated current milestone status

---

## 5. Test & Live Wazuh Pipeline Verification

### A. Python Backend Test Suite (`.venv`)
Command: `python -m unittest discover -s tests -v` (`PYTHONPATH=C:\Projects\wazuh-soar\src`)  
Result: **`Ran 52 tests in 4.348s — OK (skipped=3)`** (`49` passed, `0` failed; `3` skipped are live Indexer TLS env-var tests inside sandbox).
- All prior Phases 1, 3, 4A–4D tests passed with zero regressions.
- All **8** new Phase E1 tests in [test_phase_e1.py](file:///C:/Projects/wazuh-soar/tests/test_phase_e1.py) passed:
  - Unique per-run hostname (`sim-win-*.lab.local`) & distinct string-typed provenance fields
  - Rejects contradictory `historical_replay` + `synthetic=True`, `synthetic_simulation` + `synthetic=False`, and mixed `soar_provenance` + `soar_replay`
  - **Real concurrent delivery:** 4 threads × 15 + **3 independent OS subprocesses** × 15 = **105** intact, valid JSONL lines, zero interleaving
  - Duplicate fingerprint skipping, **partial-write truncation rollback**, and unterminated-line append guard
  - Migration 5 preserves 17 alerts with `NULL` provenance and unchanged `raw_json` SHA-256
  - Normalizer extracts EID 1 `image`, EID 11 `targetFilename`, `soar_provenance`, legacy `soar_replay` (`run_id=None`), preserves `_index::_id`, separates `event_timestamp` from `indexed_timestamp`, verifies `run_id` / `source_mode` API filters and `health.version == "0.4.0d"`
  - `RunRepository` interrupted/partial-failure run tracking (`partial_failure`, `generated: 2`, `delivered: 1`, `failed: 1`)
  - Dataset discovery marks 3 Sysmon XML logs supported and flags non-Sysmon logs unsupported

### B. Frontend Regression Tests
Command: `npm test` in `C:\Projects\wazuh-soar\frontend`  
Result: **`Test Files 5 passed (5) | Tests 33 passed (33)`** (`6.53s`).

### C. Live Wazuh Pipeline & `wazuh-logtest` Verification (Non-Destructive)
- **Containers:** `single-node-wazuh.manager-1`, `single-node-wazuh.indexer-1`, `single-node-wazuh.dashboard-1` — all **`Up 13 hours`**.
- **Windows Agent:** ID `001` **`GooningMachine`** — **`Active`**.
- **`wazuh-logtest` v4.14.9** on a synthetic Sysmon Event ID 10 payload with `soar_provenance` (in-memory only, nothing written to `ingest/sysmon_replay.jsonl`):
  - Decoded as `name: 'json'`
  - **All 8 `soar_provenance.*` fields preserved verbatim as strings** (`run_id`, `mode`, `source_ref_id`, `event_seq`, `synthetic`, `fingerprint`, `emitted_at`, `simulated_host`)
  - `win.system.computer: 'sim-win-81148826.lab.local'`, `win.system.systemTime: '2026-12-30T04:30:00.0000000Z'`
  - **Triggered existing custom rule `100115`** (level **`12`**, MITRE **`T1003.001`** Credential Access / LSASS Memory) with **zero Wazuh rule or `ossec.conf` modifications**!

---

## 6. Known Notes & Limitations

1. **No E1 changes committed to Git yet:** Your baseline commit exists cleanly on `main`; E1 changes sit in the working tree so you can inspect `git diff` before deciding to commit.
2. **Existing `ingest/sysmon_replay.jsonl` untouched:** Synthetic delivery was verified through `wazuh-logtest` (non-destructive) and temp JSONL files during concurrency tests. Real live end-to-end delivery through the Windows agent into Indexer will occur in **E2** (small historical batch) and **E3** (first synthetic scenario).
3. **No `.env` file on disk yet:** Create `C:\Projects\wazuh-soar\.env` from `.env.example` before manual live backend/Indexer runs.
4. **Test-only warning:** `StarletteDeprecationWarning` (`httpx` vs `httpx2`) remains harmless.

---

## 7. Next Step

Phase E1 is complete and verified. **Stopped here awaiting your review and explicit approval before starting Phase E2 (Historical Replay Engine API).**
