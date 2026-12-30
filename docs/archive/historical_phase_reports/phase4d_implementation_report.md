# Phase 4D Implementation Report — Response Orchestration & Approval (SIMULATED ONLY)

**Date:** 2026-12-30  
**Project:** `C:\Projects\wazuh-soar`  
**Stack:** Python 3.14 (`.venv`), FastAPI `0.170.3`, Pydantic `2.14.4`, Uvicorn `0.58.0`, SQLite (WAL mode)  
**API Version:** `0.4.0d`  
**Status:** **COMPLETE — STOPPED for review (Phase 5 frontend not started)**

> **Safety Confirmation:** **NO real endpoint actions were performed.** Zero subprocesses, shells, scripts, firewall changes, account modifications, process kills, file quarantines, or Wazuh Active Response commands exist anywhere in this implementation. Every simulation returns `simulation: true` and `real_endpoint_modified: false`.

---

## 1. Phase 4C Follow-Ups Resolved Before Phase 4D

Both flags raised during your Phase 4C review were addressed directly:

1. **Alert status history in incident timeline:**  
   Verified that `get_timeline()` in [investigation_repository.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/investigation_repository.py) originally merged `incident_audit_log` and linked `alerts`, omitting `alert_status_history`. Updated it additively to query `alert_status_history` joined on `incident_alerts` (`WHERE ia.incident_id = ?`), emitting `event_type: "alert_status_changed"`, `source_category: "analyst_action"`, with original `changed_by` and `changed_at` preserved (and unrelated alerts excluded). Verified by `test_timeline_includes_linked_alert_status_history_only`.
2. **Analyst identity vs backend authentication:**  
   Documented in [phase4c_implementation_report.md](file:///C:/Projects/wazuh-soar/docs/phase4c_implementation_report.md) and carried directly into Phase 4D: `X-API-Key` authenticates the API *client* (`api_key_client`), **not** an individual human analyst. Phase 4D stores **both** the caller-supplied (simulated) analyst name (`requested_by`, `approved_by`, `rejected_by`, `cancelled_by`, `executed_by`) **and** the backend-authenticated principal (`*_auth_principal`).

---

## 2. Database Backup & Migration 4 Schema

### Pre-Migration Backup
- Backup path: `C:\Projects\wazuh-soar\backups\soar.db.pre4d.bak.20261230_033110`
- SHA-256 (verified identical to `data/soar.db` before migration):  
  `100A5AE3AC38FEFBD46BE9DC9CD5C7DBDB2D492DCF2D16081547FE0F50A7531F`

### Migration 4 (`phase4d_response_orchestration`)
Added purely additively in [database.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/database.py):

#### A. `response_actions`
Stores every response request and its server-controlled lifecycle state (`response_id PK`, `incident_id` nullable FK → `incidents`, `alert_identity` nullable soft reference, `action_id`, `action_name`, `risk_level`, `parameters_json`, `status`, actor + `*_auth_principal` + timestamp columns for request/approve/reject/cancel/execute, `completed_at`, `simulation_result_json`, `error_message`, `created_at`, `updated_at`).
- Enforces `CHECK (incident_id IS NOT NULL OR alert_identity IS NOT NULL)` at the database level.
- Enforces allowed `status` and `risk_level` values with SQLite `CHECK` constraints.
- **Alert reference strategy:** `alert_identity` is intentionally a soft reference (validated transactionally against `alerts` at request creation) rather than a strict FK, so future alert archival/rotation never breaks historical response records.

#### B. `response_action_history` (Append-Only)
Immutable log of every state transition (`history_id PK`, `response_id FK`, `previous_status`, `new_status`, `actor`, `auth_principal`, `reason`, `details_json`, `occurred_at`). Protected by triggers:
- `trg_response_action_history_no_update`
- `trg_response_action_history_no_delete`

#### C. `response_approvals` (Append-Only)
Immutable record of approval/rejection decisions (`approval_id PK`, `response_id FK`, `decision` [`approved|rejected`], `approver`, `auth_principal`, `reason`, `decided_at`). Protected by triggers:
- `trg_response_approvals_no_update`
- `trg_response_approvals_no_delete`

---

## 3. Files Created / Modified

| File | Action | Purpose |
|---|---|---|
| [database.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/database.py) | Modified | Added additive Migration 4 + 4 append-only triggers |
| [response_catalog.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/response_catalog.py) | Created | Static server-controlled catalog of 6 simulated actions |
| [response_engine.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/response_engine.py) | Created | Pure-Python parameter validator & local simulation handlers (zero shell/network/endpoint calls) |
| [response_schemas.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/response_schemas.py) | Created | Pydantic v2 schemas (`extra="forbid"`, blocks client-controlled fields) |
| [response_repository.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/response_repository.py) | Created | State machine, separation of duties, `BEGIN IMMEDIATE` atomic execution lock, history/approvals/audit |
| [routes/responses.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/routes/responses.py) | Created | All 8 authenticated `/api/v1/response/*` endpoints |
| [investigation_repository.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/investigation_repository.py) | Modified | Added linked `alert_status_history` to `get_timeline()` |
| [app.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/app.py) | Modified | Version `0.4.0d`, wired `ResponseRepository` & `responses.router` |
| [test_response_phase4d.py](file:///C:/Projects/wazuh-soar/tests/test_response_phase4d.py) | Created | 7 comprehensive test methods covering all 30 Phase 4D requirements + real concurrent execution |
| [test_investigation_phase4c.py](file:///C:/Projects/wazuh-soar/tests/test_investigation_phase4c.py) | Modified | Added `test_timeline_includes_linked_alert_status_history_only`; relaxed schema check to `>= 3` |
| [verify_phase4d_live.py](file:///C:/Projects/wazuh-soar/scripts/verify_phase4d_live.py) | Created | Idempotent live Migration 4 + triggers + `raw_json` SHA-256 verification |
| [README.md](file:///C:/Projects/wazuh-soar/README.md) | Modified | Updated status, file tree, and Phase 4D PowerShell examples |

---

## 4. Response Action Catalog (Static & Server-Controlled)

| `action_id` | Display Name | Risk Level | Requires Approval | Required Parameters | Optional Parameters |
|---|---|---|---|---|---|
| `isolate_host` | Isolate Host | `high` | `true` | `hostname` | `isolation_profile`, `notes` |
| `disable_user` | Disable User Account | `high` | `true` | `username` | `domain`, `notes` |
| `terminate_process` | Terminate Process | `high` | `true` | `hostname`, `process_image` | `process_id`, `notes` |
| `quarantine_file` | Quarantine File | `medium` | `true` | `hostname`, `file_path` | `sha256`, `notes` |
| `block_ip` | Block IP Address | `medium` | `true` | `ip_address` (validated via `ipaddress`) | `direction`, `duration_minutes`, `notes` |
| `collect_forensics` | Collect Forensic Evidence | `low` | `true` | `hostname` | `artifacts`, `notes` |

Forbidden parameter keys (`command`, `cmd`, `script`, `powershell`, `bash`, `shell`, `exec`, `eval`, `code`, `handler`, `risk_level`, `requires_approval`, `status`) and unknown action IDs are rejected with HTTP `422`.

---

## 5. Lifecycle State Machine & Separation of Duties

```text
pending_approval ──approve──▶ approved ──execute──▶ executing ──▶ completed
        │                        │                      │
        └──reject──▶ rejected    ├──cancel──▶ cancelled └──error──▶ failed
                                 └──fail────▶ failed
```

- **Explicit validation (`VALID_TRANSITIONS`):** Terminal states (`rejected`, `cancelled`, `completed`, `failed`) permit no further transitions (`409 Conflict`).
- **Separation of duties (simulated):** `approver` cannot match `requested_by` (case-insensitive → `409 Conflict`). Both claimed names and `auth_principal` (`api_key_client`) are preserved on every record.
- **Idempotent & concurrency-safe execution:** `execute_request()` acquires `BEGIN IMMEDIATE` and executes a conditional `UPDATE response_actions SET status='executing' WHERE response_id=? AND status='approved'`. Only the caller with `rowcount == 1` proceeds to the pure-Python simulator; any duplicate or concurrent caller receives `409 Conflict` without re-executing.
- **Crash handling (documented):** If the process crashes after committing `executing`, startup does **not** silently re-run the action. An operator would need to inspect and reconcile the interrupted record manually.
- **Safe failure handling:** Simulation errors transition cleanly to `failed` with a sanitized `error_message` (no tracebacks or secrets leaked).

---

## 6. API Endpoint Reference

All endpoints require `X-API-Key` (`401` if invalid/missing, `503` if `SOAR_API_KEY` unset):

| Method | Path | Purpose | Status Codes |
|---|---|---|---|
| `GET` | `/api/v1/response/actions` | Return static catalog of 6 simulated actions | `200`, `401` |
| `POST` | `/api/v1/response/requests` | Create request (`pending_approval`); requires `incident_id` and/or `alert_identity` | `201`, `401`, `404`, `422` |
| `GET` | `/api/v1/response/requests` | List/filter requests (`status`, `action_id`, `incident_id`, `alert_identity`, pagination) | `200`, `401` |
| `GET` | `/api/v1/response/requests/{response_id}` | Full request detail + immutable `history` + `approvals` | `200`, `401`, `404` |
| `POST` | `/api/v1/response/requests/{response_id}/approve` | Approve (`approver`, `reason`; blocks self-approval) | `200`, `401`, `404`, `409`, `422` |
| `POST` | `/api/v1/response/requests/{response_id}/reject` | Reject (`approver`, `reason`) | `200`, `401`, `404`, `409`, `422` |
| `POST` | `/api/v1/response/requests/{response_id}/cancel` | Cancel before execution (`cancelled_by`, `reason`) | `200`, `401`, `404`, `409`, `422` |
| `POST` | `/api/v1/response/requests/{response_id}/execute` | Run local simulation once (`executed_by`) | `200`, `401`, `404`, `409`, `422` |

All incident-linked transitions emit `incident_audit_log` rows (`response_requested`, `response_approved`, `response_rejected`, `response_cancelled`, `response_execution_started`, `response_execution_completed`, `response_execution_failed`) which automatically appear in `GET /api/v1/incidents/{incident_id}/timeline` under `source_category: "response_action"`.

---

## 7. Verification Results

### Automated Test Suite (`.venv`)
Command: `python -m unittest discover -s tests -v` (with `PYTHONPATH=C:\Projects\wazuh-soar\src`)  
Result: **`Ran 44 tests in 2.389s — OK (skipped=3)`** (`41` passed, `0` failed; `3` skipped are the live Indexer TLS tests without env vars inside the sandbox).

Phase 4D test coverage ([test_response_phase4d.py](file:///C:/Projects/wazuh-soar/tests/test_response_phase4d.py)):
1. `test_catalog_predefined_only_and_client_overrides_rejected`
2. `test_request_targeting_incident_alert_and_db_check`
3. `test_approval_sod_rejection_cancellation_and_invalid_transitions`
4. `test_simulated_execution_all_actions_no_subprocess_and_timeline_audit` (patches `subprocess.Popen` and `subprocess.run` to fail if called)
5. `test_concurrent_execution_runs_simulation_exactly_once` (2 threads + `threading.Barrier` + 2 independent `ResponseRepository` SQLite connections → `call_count == 1`, outcomes `["completed", "conflict"]`)
6. `test_simulation_failure_records_failed_state_without_traceback`
7. `test_auth_required_rollback_and_append_only_triggers`

Plus Phase 4C follow-up: `test_timeline_includes_linked_alert_status_history_only` — **PASS**.  
Every Phase 4D test also asserts the SHA-256 digest of all 17 `alerts.raw_json` rows is identical before and after.

### Live Database Verification (`scripts/verify_phase4d_live.py`)
- `schema_version`: **`4`** (migrations `1–4` applied idempotently)
- Active append-only triggers (6):
  - `trg_incident_audit_log_no_delete`, `trg_incident_audit_log_no_update`
  - `trg_response_action_history_no_delete`, `trg_response_action_history_no_update`
  - `trg_response_approvals_no_delete`, `trg_response_approvals_no_update`
- `alerts.raw_json` SHA-256 before & after Migration 4:  
  `3358dd7e472b6141e94ce4d51b024342b566b9620e9272adc4f28e2c65a7f126` (`raw_json_unchanged: true`)
- Live table counts (zero test data written): `alerts: 17`, `poll_checkpoints: 1`, `incidents: 0`, `response_actions: 0`, `response_action_history: 0`, `response_approvals: 0`.

---

## 8. Remaining Limitations (Honest Assessment)

1. **Simulated identity only:** Single shared `X-API-Key` authenticates the API client (`api_key_client`), not individual users. Separation of duties (`approver != requested_by`) is therefore simulated governance rather than cryptographic RBAC.
2. **No `.env` file on disk yet:** Copy `.env.example` to `.env` before manually starting `python -m wazuh_soar.api`.
3. **No automatic recovery for `executing` rows after crash:** Intentionally fails safe (never silently re-executes).
4. **Minor `integration/storage.py` note:** Still omits `PRAGMA busy_timeout=5000;` (left untouched for scope discipline).
5. **Test-only warning:** `StarletteDeprecationWarning` about `httpx` vs `httpx2`.

---

## 9. Next Step

Phase 4D is complete and verified. **Stopped here awaiting your explicit approval before starting Phase 5 (Frontend & Analyst Dashboard).**
