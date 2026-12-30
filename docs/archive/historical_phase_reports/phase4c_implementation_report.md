# Phase 4C Implementation Report — Investigation Workspace

**Date:** 2026-12-30  
**Project:** `C:\Projects\wazuh-soar`  
**Stack:** Python 3.14 (`.venv`), FastAPI `0.170.3`, Pydantic `2.14.4`, Uvicorn `0.58.0`, SQLite (WAL mode)  
**API Version:** `0.4.0c`  
**Status:** **COMPLETE — STOPPED for review (Phase 4D not started)**

---

## 1. Objective & Scope

Phase 4C builds the **Investigation Workspace** backend on top of Phase 4A (alert management) and Phase 4B (incident management and explainable correlation):
- Investigation notes with immutable revision history and soft deletion.
- Structured investigation findings (`observation`, `hypothesis`, `confirmed_evidence`, `benign_explanation`, `conclusion`).
- Unified chronological incident timeline separating source security events from analyst actions (and reserving `response_action` for Phase 4D).
- Paginated evidence viewer preserving untouched raw Wazuh JSON.
- Transactional, **append-only** incident audit trail covering both Phase 4B and Phase 4C mutations.

Strictly **out of scope**:
- No response playbooks or simulated endpoint actions (Phase 4D).
- No frontend UI (Phase 5).
- No full 7,960-event dataset replay (Phase 6).
- No changes to Wazuh rules, Windows Agent `ossec.conf`, Docker containers, or original alert records in `data/soar.db`.

---

## 2. Pre-Implementation Audit Findings

Before editing any file, we audited [alert_repository.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/alert_repository.py), [schemas.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/schemas.py), [routes/alerts.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/routes/alerts.py), [auth.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/auth.py), [incident_repository.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/incident_repository.py), [incident_schemas.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/incident_schemas.py), [correlation.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/correlation.py), and [database.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/database.py):

1. **Data models:**
   - `alerts` keeps normalized fields + untouched `raw_json`, separating `event_timestamp` (original Sysmon `systemTime`) from `ingestion_timestamp`/`indexed_timestamp`, and `agent_name` (collecting agent) from `source_computer` (original Windows host).
   - `incidents` and `incident_alerts` handle incident lifecycle and M:N links with `severity` separate from `priority`.
2. **Raw Wazuh evidence gap:** Previously only `GET /api/v1/alerts/{alert_id}` returned `raw_alert` for a single alert; there was no paginated incident-level evidence endpoint exposing `process`, `agent`, `timestamps`, and untouched `raw_alert` together.
3. **Migration mechanism:** `database.py` applies purely additive SQL scripts tracked in `schema_migrations` (`1: phase4a_status_history`, `2: phase4b_incidents_and_links`).
4. **Audit gaps found in Phase 4B:** Alert status changes were already audited in `alert_status_history`, but **all four incident-level mutations lacked audit rows**:
   - `create_incident()` (incident creation + initial linked alerts)
   - `update_incident()` (status, severity, priority, classification, assignment, title/description)
   - `add_alerts()` (alert linking)
   - `remove_alert()` (alert unlinking)
   - Additionally, `PATCH /incidents/{id}` and `DELETE /incidents/{id}/alerts/{alert_id}` did not accept actor attribution (`updated_by`, `removed_by`). Added both with safe `"local-analyst"` defaults for full backward compatibility with Phase 4B callers.

---

## 3. Database Backup & Migration 3 Schema

### Pre-Migration Backup
- Backup path: `C:\Projects\wazuh-soar\backups\soar.db.pre4c.bak.20261230_032514`
- SHA-256 (verified identical to `data/soar.db` before migration):  
  `824C1CAA4D13E8A965A2EA06F56466698FD941F829B832218481529C4F0C284C`

### Migration 3 (`phase4c_investigation_workspace`)
Added purely additively in [database.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/database.py):

1. **`incident_notes`** (`note_id PK`, `incident_id FK`, `author`, `content`, `is_deleted`, `deleted_at`, `deleted_by`, `created_at`, `updated_at`) — preserves original `author` and supports soft deletion (`CHECK (is_deleted IN (0, 1))`).
2. **`incident_note_history`** (`history_id PK`, `note_id FK`, `incident_id FK`, `version`, `previous_content`, `new_content`, `edited_by`, `change_type` [`created|updated|soft_deleted`], `changed_at`) — preserves every revision of every note.
3. **`incident_findings`** (`finding_id PK`, `incident_id FK`, `analyst`, `finding_type`, `title`, `description`, `confidence`, `created_at`, `updated_at`) — enforces valid `finding_type` and `confidence` enums at both Pydantic **and** SQLite `CHECK` constraint levels.
4. **`incident_audit_log`** (`audit_id PK`, `incident_id FK` without cascade delete, `action`, `actor`, `entity_type`, `entity_id`, `previous_value_json`, `new_value_json`, `description`, `occurred_at`).
   - Protected by two SQLite triggers enforcing append-only immutability even outside the API:
     - `trg_incident_audit_log_no_update` (`BEFORE UPDATE` → `ABORT`)
     - `trg_incident_audit_log_no_delete` (`BEFORE DELETE` → `ABORT`)

---

## 4. Files Created / Modified

| File | Action | Purpose |
|---|---|---|
| [database.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/database.py) | Modified | Added additive Migration 3 + append-only triggers |
| [audit_logger.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/audit_logger.py) | Created | Shared `append_audit_event(conn, ...)` helper for same-transaction auditing |
| [investigation_schemas.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/investigation_schemas.py) | Created | Pydantic v2 models for notes, note history, findings, timeline, evidence, audit |
| [investigation_repository.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/investigation_repository.py) | Created | Transactional repository for notes, findings, unified timeline, evidence viewer, audit reader |
| [routes/investigation.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/routes/investigation.py) | Created | All 11 authenticated Phase 4C endpoints |
| [incident_schemas.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/incident_schemas.py) | Modified | Added optional `updated_by` (default `"local-analyst"`) to `IncidentUpdateRequest` |
| [incident_repository.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/incident_repository.py) | Modified | Added transactional `append_audit_event()` calls to `create_incident`, `update_incident`, `add_alerts`, `remove_alert` |
| [routes/incidents.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/routes/incidents.py) | Modified | Passed `updated_by`, `removed_by`, and `reason` into repository audit logs |
| [app.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/app.py) | Modified | Version `0.4.0c`, registered `InvestigationRepository` and `investigation.router` |
| [test_investigation_phase4c.py](file:///C:/Projects/wazuh-soar/tests/test_investigation_phase4c.py) | Created | 9 automated tests on isolated temp DB copies |
| [test_incidents_phase4b.py](file:///C:/Projects/wazuh-soar/tests/test_incidents_phase4b.py) | Modified | Relaxed schema check from `== 2` to `>= 2` after Migration 3 |
| [verify_phase4c_live.py](file:///C:/Projects/wazuh-soar/scripts/verify_phase4c_live.py) | Created | Idempotent live Migration 3 + trigger + record-preservation check |
| [README.md](file:///C:/Projects/wazuh-soar/README.md) | Modified | Updated status, tree, and Phase 4C PowerShell examples |

---

## 5. API Endpoint Reference

All endpoints require the `X-API-Key` header (`401` if invalid/missing, `503` if `SOAR_API_KEY` is unset).

| Method | Path | Purpose | Status Codes |
|---|---|---|---|
| `POST` | `/api/v1/incidents/{incident_id}/notes` | Create investigation note (+ history v1 + `note_created` audit) | `201`, `401`, `404`, `422` |
| `GET` | `/api/v1/incidents/{incident_id}/notes` | List notes (`limit`, `offset`, `include_deleted=false`) | `200`, `401`, `404` |
| `GET` | `/api/v1/incidents/{incident_id}/notes/{note_id}` | Get note with full revision history | `200`, `401`, `404` |
| `PATCH` | `/api/v1/incidents/{incident_id}/notes/{note_id}` | Edit content (`editor` required; original `author` immutable; appends history + audit) | `200`, `401`, `404`, `409`, `422` |
| `DELETE` | `/api/v1/incidents/{incident_id}/notes/{note_id}` | Soft-delete note (preserves row/history; `?deleted_by=...`) | `200`, `401`, `404`, `409`, `422` |
| `POST` | `/api/v1/incidents/{incident_id}/findings` | Record structured finding (`finding_type`, `confidence`, `analyst`) | `201`, `401`, `404`, `422` |
| `GET` | `/api/v1/incidents/{incident_id}/findings` | List & filter findings (`finding_type`, `confidence`, pagination) | `200`, `401`, `404` |
| `PATCH` | `/api/v1/incidents/{incident_id}/findings/{finding_id}` | Explicitly update finding (`updated_by` required; audited) | `200`, `401`, `404`, `422` |
| `GET` | `/api/v1/incidents/{incident_id}/timeline` | Unified chronological timeline (`include_security_events`, `event_type`, pagination) | `200`, `401`, `404` |
| `GET` | `/api/v1/incidents/{incident_id}/evidence` | Paginated linked alerts with untouched `raw_alert` and explicit `null` missing fields | `200`, `401`, `404` |
| `GET` | `/api/v1/incidents/{incident_id}/audit` | Read-only append-only audit log (`action`, pagination; `PATCH`/`DELETE` → `405`) | `200`, `401`, `404` |

---

## 6. Architecture Explained Simply (Beginner-Friendly Guide)

- **Why a shared `audit_logger.py`?** Every time an analyst changes an incident, links/unlinks an alert, edits a note, or records a finding, the change **and** its audit log row happen inside the **same SQLite `with conn:` transaction**. If either fails, both roll back — you can never end up with an un-audited change or a ghost audit entry.
- **Why synthesize the timeline instead of duplicating rows?** Storing a second copy of every event in a `timeline` table risks drift. Instead, `get_timeline()` merges:
  1. `incident_audit_log` rows → tagged `source_category: "analyst_action"` (or `"response_action"` whenever Phase 4D writes an `action` starting with `response_`).
  2. Linked `alerts` rows → tagged `source_category: "security_event"`, sorted by original Sysmon `event_timestamp` (e.g., `2021-02-03`), while keeping `wazuh_indexed_timestamp` (`2026-12-29`) and `collecting_agent_name` (`GooningMachine`) explicitly separate inside `metadata`.
- **Why soft-delete notes and immutable `author`?** During a real incident review or legal inquiry, silently destroying analyst reasoning loses context. Soft deletion hides clutter from the default list while keeping the full edit chain (`created` → `updated` → `soft_deleted`) recoverable. `extra="forbid"` rejects any attempt to spoof `author` on `PATCH`.
- **Why explicit `finding_type` & `confidence`?** Analysts distinguish facts (`observation`), guesses (`hypothesis`), verified artifacts (`confirmed_evidence`), benign causes (`benign_explanation`), and final verdicts (`conclusion`). Nothing in the backend ever promotes a `hypothesis` automatically.
- **Why `raw_alert` in `/evidence`?** Structured process/agent/timestamp fields make UI triage fast, while untouched `raw_alert` guarantees analysts can always verify the exact original Wazuh JSON (and missing fields stay explicit `null`, never guessed; `user_account` ignores Sysmon's `S-1-5-18`).

---

## 7. Verification Results

### Automated Test Suite (`.venv`)
Command: `python -m unittest discover -s tests -v` (with `PYTHONPATH=C:\Projects\wazuh-soar\src`)  
Result: **`Ran 36 tests in 1.658s — OK (skipped=3)`**
- `33` passed, `0` failed.
- `3` skipped: only the live Indexer TLS tests (`WAZUH_INDEXER_*` env vars intentionally omitted in sandbox).
- All **9** new Phase 4C tests in [test_investigation_phase4c.py](file:///C:/Projects/wazuh-soar/tests/test_investigation_phase4c.py) passed:
  1. `test_migration_version_3_preserves_existing_records`
  2. `test_auth_required_on_all_phase4c_endpoints`
  3. `test_notes_crud_revision_history_and_soft_delete`
  4. `test_findings_validation_and_manual_confirmation`
  5. `test_timeline_chronological_ordering_and_timestamp_separation`
  6. `test_audit_trail_completeness_and_append_only_triggers`
  7. `test_evidence_viewer_preserves_raw_json_and_explicit_missing_fields`
  8. `test_transaction_rollback_on_audit_failure`
  9. `test_missing_incident_and_invalid_ids_return_404`

### Live Database Verification (`scripts/verify_phase4c_live.py`)
- `schema_version`: **`3`** (migrations `1`, `2`, and `3` applied cleanly and idempotently)
- Append-only triggers active: `trg_incident_audit_log_no_delete`, `trg_incident_audit_log_no_update`
- Live table counts (all Phase 3/4A/4B records intact, zero test data written):
  - `alerts`: `17`
  - `alert_status_history`: `0`
  - `poll_checkpoints`: `1`
  - `incidents`: `0`
  - `incident_alerts`: `0`
  - `incident_notes`: `0`
  - `incident_note_history`: `0`
  - `incident_findings`: `0`
  - `incident_audit_log`: `0`

---

## 8. PowerShell Commands to Run & Test

```powershell
cd C:\Projects\wazuh-soar
.\.venv\Scripts\Activate.ps1

# Verify live Migration 3 + triggers (no test rows written)
python scripts\verify_phase4c_live.py

# Run Phase 4C automated tests (temp DB copies only)
$env:PYTHONPATH = "C:\Projects\wazuh-soar\src"
python -m unittest discover -s tests -p "test_investigation_phase4c.py" -v

# Run full test suite (Phases 1, 3, 4A, 4B, 4C)
python -m unittest discover -s tests -v

# Start backend API (requires .env with SOAR_API_KEY)
python -m wazuh_soar.api
```

Example `Invoke-RestMethod` commands for notes, findings, timeline, evidence, and audit are included in [README.md](file:///C:/Projects/wazuh-soar/README.md).

---

## 9. Known Notes & Limitations

1. **No `.env` file on disk yet:** Copy `.env.example` to `.env` and populate `SOAR_API_KEY` (plus Indexer creds for `/alerts/sync`) before starting `python -m wazuh_soar.api` manually.
2. **Test-only warning:** `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead.` (does not affect runtime API behavior).
3. **Minor concurrency note from Phase 4B:** `integration/storage.py` still does not set `PRAGMA busy_timeout=5000;` (left unchanged for minimal scope).
4. **Incident creation history:** Any hypothetical pre-existing incidents created before Phase 4C would not have retroactive `incident_created` audit rows (our live DB had `0` incidents at Migration 3).
5. **Analyst identity attribution vs backend authentication:** `X-API-Key` authenticates the API *client* (`api_key_client`), **not** an individual human analyst. Caller-supplied attribution fields (`author`, `editor`, `analyst`, `updated_by`, `removed_by`) are therefore **claimed (simulated) analyst attributions**, not independently verified user identities. This is acceptable for an academic single-key project; Phase 4D explicitly stores both the claimed analyst (`requested_by`, `approved_by`, `rejected_by`, `cancelled_by`, `executed_by`) **and** the backend-authenticated principal (`*_auth_principal`).
6. **Follow-up update — alert status history in timeline:** Verified that `get_timeline()` originally omitted `alert_status_history` rows. Updated [investigation_repository.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/investigation_repository.py) to include `alert_status_history` transitions for alerts linked to the incident (`event_type: "alert_status_changed"`, `source_category: "analyst_action"`), preserving `changed_by` and `changed_at`, while excluding unrelated alerts. Verified by `test_timeline_includes_linked_alert_status_history_only`.

---

## 10. Next Step

Phase 4C is complete and verified. **Stopped here awaiting your explicit approval before starting Phase 4D (Response Orchestration and Approval — simulated only).**
