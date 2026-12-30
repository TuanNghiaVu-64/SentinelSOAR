# Phase 4B Implementation Report — Incident Management and Explainable Correlation

**Date:** 2026-12-30  
**Project:** `C:\Projects\wazuh-soar`  
**Stack:** Python 3.14 (`.venv`), FastAPI `0.170.3`, Pydantic `2.14.4`, Uvicorn `0.58.0`, SQLite (WAL mode)  
**API Version:** `0.4.0b`  
**Status:** **COMPLETE — STOPPED for review (Phase 4C not started)**

---

## 1. Objective & Scope

Phase 4B adds **incident management**, **many-to-many alert-to-incident relationships**, and an **explainable, deterministic correlation engine** on top of the Phase 4A backend foundation and Phase 3 Wazuh Indexer integration.

Strictly **out of scope** for this milestone:
- No Phase 4C features (investigation notes, timeline, findings).
- No Phase 4D features (response playbooks or simulated response execution).
- No frontend (Phase 5).
- No full 7,960-event dataset replay (Phase 6).
- No changes to Wazuh rules, Windows Agent `ossec.conf`, Docker containers, or original alert records in `data/soar.db`.

---

## 2. Step 1 — Pre-Implementation Audit Findings

Before modifying any files, the existing schema, repositories, authentication, and migration system were audited (`scripts/audit_phase4b_pre.py`):

1. **How alert status is derived:** `alerts.status` is stored directly on the `alerts` table (default `'new'`), and every analyst status transition is recorded in `alert_status_history` (Migration 1).
2. **Sync preserves analyst status:** `src/wazuh_soar/integration/storage.py` uses `INSERT OR IGNORE` and only updates `last_seen_at` on conflicts, so repeated Indexer syncs never overwrite analyst `status` or original `raw_json`.
3. **API authentication:** All protected endpoints use constant-time `X-API-Key` validation (`src/wazuh_soar/api/auth.py`) sourced from `SOAR_API_KEY`. Fail-closed (`503` if unset, `401` if invalid/missing).
4. **Migration mechanism:** `src/wazuh_soar/api/database.py` tracks applied versions in `schema_migrations` and runs purely additive SQL scripts inside transactions (no `DROP TABLE` or destructive `ALTER TABLE`).
5. **Concurrency & transaction observations:**
   - **Fixed in Phase 4B:** `app.py` CORS `allow_methods` previously omitted `"DELETE"`, which would have blocked browser clients from calling `DELETE /api/v1/incidents/{incident_id}/alerts/{alert_id}` in Phase 5. Added `"DELETE"`.
   - **Documented (left unchanged for minimal scope):** `integration/storage.py` sets `PRAGMA journal_mode=WAL;` and `PRAGMA foreign_keys=ON;` (lines 77–78) but does not set `PRAGMA busy_timeout=5000;` (unlike `api/database.py`).
   - **Improved in new repository:** `incident_repository.py` reads back newly created/updated records on the **same SQLite connection** inside `create_incident()`, `update_incident()`, and `add_alerts()` instead of opening a second connection after commit.
6. **Sysmon user-field trap:** In Windows Sysmon XML, `System.Security.UserID` is always `S-1-5-18` (the `SYSTEM` account running the Sysmon service), **not** the actor who triggered the event. The real actor account appears only in `eventdata.user` (e.g., on Event ID 1). The correlation engine explicitly uses `eventdata.user` only.

---

## 3. Database Backup & Migration 2 Schema

### Pre-Migration Backup
- Backup path: `C:\Projects\wazuh-soar\backups\soar.db.pre4b.bak.20261230_030921`
- SHA-256 (verified identical to `data/soar.db` before migration):  
  `89DB46D04E32F765F9193FBEA9008A9069ABBDF4A718EB98A2EBEC2B8DFC405D`

### Migration 2 (`phase4b_incidents_and_links`)
Added to `MIGRATIONS` in [database.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/database.py):

#### Table: `incidents`
| Column | Type | Constraints / Default | Purpose |
|---|---|---|---|
| `incident_id` | `TEXT` | `PRIMARY KEY` | Generated ID (`INC-YYYYMMDD-XXXXXXXX`) |
| `title` | `TEXT` | `NOT NULL` | Concise analyst-facing title |
| `description` | `TEXT` | nullable | Optional summary/context |
| `severity` | `TEXT` | `NOT NULL DEFAULT 'medium'` | Technical risk (`low`, `medium`, `high`, `critical`) |
| `priority` | `TEXT` | `NOT NULL DEFAULT 'p3'` | Operational urgency (`p1`, `p2`, `p3`, `p4`) |
| `status` | `TEXT` | `NOT NULL DEFAULT 'new'` | Lifecycle (`new`, `investigating`, `contained`, `resolved`, `closed`) |
| `classification` | `TEXT` | `NOT NULL DEFAULT 'unclassified'` | Verdict (`unclassified`, `true_positive`, `false_positive`, `benign_positive`, `suspicious`) |
| `created_at` | `TEXT` | `NOT NULL` | UTC ISO-8601 creation time |
| `updated_at` | `TEXT` | `NOT NULL` | UTC ISO-8601 last modification time |
| `created_by` | `TEXT` | `NOT NULL` | Analyst or creator label |
| `assigned_to` | `TEXT` | nullable | Assigned analyst |
| `resolved_at` | `TEXT` | nullable | Auto-set on `resolved`/`closed`; cleared if reopened |

Indexes: `idx_incidents_status`, `idx_incidents_severity`, `idx_incidents_priority`, `idx_incidents_created_at`.

**Why `severity` and `priority` are separate:** Severity measures the *technical impact/risk* of the security event (e.g., LSASS memory dump = `critical`). Priority measures *how urgently* the SOC must act (e.g., a lab replay or already-isolated workstation might be `p3` even if technically `high`).

#### Table: `incident_alerts` (Many-to-Many Join Table)
| Column | Type | Constraints | Purpose |
|---|---|---|---|
| `incident_id` | `TEXT` | `NOT NULL`, FK → `incidents(incident_id) ON DELETE CASCADE` | Incident reference |
| `alert_identity` | `TEXT` | `NOT NULL`, FK → `alerts(alert_identity)` | Original alert identity (`index::doc_id`) |
| `added_at` | `TEXT` | `NOT NULL` | UTC ISO-8601 link timestamp |
| `added_by` | `TEXT` | `NOT NULL` | Analyst who linked the alert |
| `reason` | `TEXT` | `NOT NULL` | Why this alert belongs to this incident |
| `correlation_rule` | `TEXT` | nullable | Optional correlation suggestion ID (e.g., `CORR-0F7335EBC7`) |

Composite primary key: `(incident_id, alert_identity)` (prevents duplicate links at the database level).  
Index: `idx_incident_alerts_alert` on `(alert_identity)` (fast reverse lookup from alert → incidents).

Unlinking (`DELETE`) removes only the row in `incident_alerts`; the underlying record in `alerts` is **never deleted or modified**.

---

## 4. Files Created / Modified

| File | Action | Purpose |
|---|---|---|
| [database.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/database.py) | Modified | Added additive Migration 2 (`phase4b_incidents_and_links`) |
| [incident_schemas.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/incident_schemas.py) | Created | Pydantic v2 enums, request/response models, strict validation (`extra="forbid"`) |
| [incident_repository.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/incident_repository.py) | Created | Parameterized transactional SQLite CRUD, duplicate skipping (`INSERT OR IGNORE`), rollback on missing alerts |
| [correlation.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/correlation.py) | Created | Explainable deterministic correlation engine (connected components, evidence breakdown) |
| [routes/incidents.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/routes/incidents.py) | Created | All 7 authenticated Phase 4B endpoints |
| [app.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/app.py) | Modified | Version `0.4.0b`, registered `IncidentRepository` & `incidents.router`, added `"DELETE"` to CORS |
| [test_incidents_phase4b.py](file:///C:/Projects/wazuh-soar/tests/test_incidents_phase4b.py) | Created | 7 automated Phase 4B tests using isolated temporary DB copies |
| [test_api_phase4a.py](file:///C:/Projects/wazuh-soar/tests/test_api_phase4a.py) | Modified | Isolated `test_sync_all_17_deduplication_and_filtering_pagination` onto a fresh temp DB so it does not depend on the live DB checkpoint |
| [verify_phase4b_live.py](file:///C:/Projects/wazuh-soar/scripts/verify_phase4b_live.py) | Created | Safe live DB migration check (idempotency, record preservation, correlation suggestions) |
| [README.md](file:///C:/Projects/wazuh-soar/README.md) | Modified | Updated status, tree, and PowerShell API examples for Phase 4B |

---

## 5. API Endpoint Reference

All endpoints under `/api/v1/incidents` require the `X-API-Key` header (`401` if invalid/missing, `503` if `SOAR_API_KEY` is unconfigured).

| Method | Path | Purpose | Key Parameters / Validation | Status Codes |
|---|---|---|---|---|
| `POST` | `/api/v1/incidents` | Create incident (+ optional initial alerts atomically) | `title` (required), `severity`, `priority`, `classification`, `created_by`, `assigned_to`, `alert_ids`, `association_reason` | `201`, `401`, `404` (missing alert → rolled back), `422` |
| `GET` | `/api/v1/incidents` | List & filter incidents | `limit` (1–500, default 50), `offset` (≥0), `status`, `severity`, `priority`, `classification`, `assigned_to` | `200`, `401`, `422` |
| `GET` | `/api/v1/incidents/{incident_id}` | Get incident + linked alerts & association metadata | Path `incident_id` | `200`, `401`, `404` |
| `PATCH` | `/api/v1/incidents/{incident_id}` | Update title, description, severity, priority, status, classification, assigned_to | Sets `resolved_at` on `resolved`/`closed`; clears `resolved_at` if reopened | `200`, `401`, `404`, `422` |
| `POST` | `/api/v1/incidents/{incident_id}/alerts` | Link alerts (many-to-many, skips duplicates) | `alert_ids` (min 1), `added_by`, `reason` (required), `correlation_rule` (optional) | `200`, `401`, `404`, `422` |
| `DELETE` | `/api/v1/incidents/{incident_id}/alerts/{alert_id}` | Unlink alert (preserves original alert) | Path `incident_id`, `alert_id` | `200`, `401`, `404` |
| `POST` | `/api/v1/incidents/correlations/suggest` | Propose explainable alert clusters (**read-only**) | `time_window_seconds` (1–86400, default 300), `min_score` (1–20, default 3), `include_low_severity` (default `false`), `alert_ids` (optional) | `200`, `401`, `422` |

---

## 6. Explainable Correlation Engine Design (Beginner-Friendly Guide)

Instead of hiding decisions inside a black-box ML model, [correlation.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/correlation.py) uses **transparent, rule-based pairwise scoring** followed by **connected-components clustering**:

1. **Hard Gates (must both pass before scoring):**
   - **Same original source computer** (`source_computer`, e.g. `win-dc-262.attackrange.local`, **not** the collecting Wazuh agent `GooningMachine`).
   - **Within the configurable event-time window** (measured using original Sysmon `event_timestamp`, **not** Wazuh ingestion time).
2. **Evidence Criteria & Weights:**

| Criterion | Weight | Meaning |
|---|---:|---|
| `same_process_guid` | +4 | Exact same `sourceProcessGuid` / `processGuid` (strongest link) |
| `lsass_access_and_dump_file_chain` | +4 | Pairs LSASS access/remote-thread with an EID 11 `.dmp` file creation |
| `same_source_image` | +2 | Same source executable path (skips generic `cmd.exe`/`powershell.exe` to reduce noise) |
| `process_create_and_lsass_access_chain` | +2 | Pairs EID 1 process creation with EID 10 LSASS access |
| `process_create_and_lsass_injection_chain` | +2 | Pairs EID 1 process creation with EID 8 LSASS remote thread |
| `process_create_and_dump_file_chain` | +2 | Pairs EID 1 process creation with EID 11 `.dmp` file creation |
| `same_user_account` | +2 | Same real actor user (`eventdata.user`; **ignores** `System.Security.UserID=S-1-5-18`) |
| `same_mitre_technique` | +2 | Shared MITRE ATT&CK technique ID(s) |
| `same_source_computer` | +1 | Context bonus (added **only** after at least one concrete non-host signal matched) |
| `within_time_window` | +1 | Context bonus (added **only** after at least one concrete non-host signal matched) |

3. **Safety Guardrails:**
   - **Never correlates on severity alone.** If zero non-host/non-severity signals match, `evaluate_pair()` returns `None`.
   - **Suggestions only.** Every returned cluster sets `auto_created_incident: false` and `analyst_review_required: true`. An analyst must decide whether to promote a suggestion into an incident via `POST /api/v1/incidents`.
   - **Full explanation.** Each cluster carries `matched_criteria`, a human-readable `explanation`, and `pair_evidence` showing every pair's score, `time_delta_seconds`, and per-criterion detail.

---

## 7. Automated Tests & Live Database Verification

### Automated Test Suite (`.venv`)
Command: `python -m unittest discover -s tests -v` (with `PYTHONPATH=C:\Projects\wazuh-soar\src`)  
Result: **`Ran 27 tests in 1.529s — OK`** (`0` failures, `0` skipped — includes Phase 1, Phase 3 including 3 live Indexer TLS tests, Phase 4A, and 7 Phase 4B tests).

Phase 4B test coverage ([test_incidents_phase4b.py](file:///C:/Projects/wazuh-soar/tests/test_incidents_phase4b.py)):
1. `test_auth_required_on_all_incident_endpoints` — confirms `401` without `X-API-Key`.
2. `test_existing_records_preserved_and_migration_version_2` — confirms `schema_version == 2`, `alerts == 17`, `poll_checkpoints >= 1`.
3. `test_incident_crud_status_lifecycle_and_separate_severity_priority` — CRUD, filtering, pagination, `severity` ≠ `priority`, `resolved_at` set/preserve/clear.
4. `test_many_to_many_duplicate_prevention_and_unlink_preserves_alert` — same alert in 2 incidents, duplicate link skip counts, unlink leaves alert in `alerts`, second unlink returns `404`.
5. `test_transaction_rollback_and_invalid_ids` — 1 valid + 1 missing alert rolls back entire incident creation; invalid IDs return `404`; invalid priority returns `422`.
6. `test_explainable_correlation_groups_related_and_separates_unrelated` — verifies both real clusters and separation of out-of-window events, plus 0 auto-created incidents.
7. `test_never_correlates_on_severity_alone` — two level-12 LSASS alerts with no shared GUID/image/user/MITRE/chain return `None` / `[]`.

### Live Database Migration & Correlation Verification
Executed `C:\Projects\wazuh-soar\.venv\Scripts\python.exe C:\Projects\wazuh-soar\scripts\verify_phase4b_live.py` (re-invoked `create_app()` twice to prove idempotency):

- **Schema version:** `2` (`1: phase4a_status_history` at `2026-12-29T20:03:55.692969+00:00`, `2: phase4b_incidents_and_links` at `2026-12-29T20:11:21.806126+00:00`).
- **Live table counts after Migration 2:**
  - `alerts`: `17` (all `status: "new"`, untouched)
  - `alert_status_history`: `0`
  - `poll_checkpoints`: `1`
  - `incidents`: `0`
  - `incident_alerts`: `0`
- **Live correlation output (`time_window_seconds=60, min_score=4, include_low_severity=false` → `14` alerts evaluated, `2` suggestions, `0` incidents auto-created):**

| Suggestion ID | Host | Event Time Range | Alerts | MITRE | Matched Criteria |
|---|---|---|---:|---|---|
| `CORR-0F7335EBC7` | `win-dc-262.attackrange.local` | `2021-02-03T21:34:49.786484900Z` → `2021-02-03T21:34:57.927792400Z` | 3 | `T1003.001` | `lsass_access_and_dump_file_chain`, `same_mitre_technique`, `same_process_guid`, `same_source_computer`, `within_time_window` |
| `CORR-D247A60C7B` | `win-dc-807.attackrange.local` | `2020-11-03T15:52:58.552189200Z` → `2020-11-03T15:53:03.660211500Z` | 9 | `T1003.001`, `T1055` | `lsass_access_and_dump_file_chain`, `process_create_and_dump_file_chain`, `process_create_and_lsass_access_chain`, `process_create_and_lsass_injection_chain`, `same_mitre_technique`, `same_process_guid`, `same_source_computer`, `same_user_account`, `within_time_window` |

Both out-of-window alerts (`RID 180245` `notprocdump64` on `win-dc-262` and `RID 1122` `powershell.exe` on `win-dc-807`) remained cleanly unclustered.

---

## 8. PowerShell Commands to Run & Test

```powershell
cd C:\Projects\wazuh-soar
.\.venv\Scripts\Activate.ps1

# Verify live DB migration + correlation suggestions (no data modified)
python scripts\verify_phase4b_live.py

# Run Phase 4B unit/API tests (uses temp DB copies)
$env:PYTHONPATH = "C:\Projects\wazuh-soar\src"
python -m unittest discover -s tests -p "test_incidents_phase4b.py" -v

# Start the backend API (requires .env with SOAR_API_KEY)
python -m wazuh_soar.api
```

Example API calls (`Invoke-RestMethod`) are documented in [README.md](file:///C:/Projects/wazuh-soar/README.md).

---

## 9. Known Limitations & Notes

1. **`integration/storage.py` lacks `PRAGMA busy_timeout=5000;`:** Low risk while single-user, but adding it in a future cleanup prevents transient `database is locked` errors if a background poll collides with an API write.
2. **No `.env` file on disk yet:** Set `SOAR_API_KEY` (and Indexer credentials for `/alerts/sync`) in `C:\Projects\wazuh-soar\.env` using `.env.example` before starting `python -m wazuh_soar.api` manually.
3. **Test-only deprecation warning:** `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead.` (does not affect runtime API behavior).
4. **Incident creation audit trail & investigation notes:** Deferred to **Phase 4C** as planned.

---

## 10. Next Step

Phase 4B is complete and verified. **Stopped here awaiting your approval before starting Phase 4C (Investigation Workspace).**
