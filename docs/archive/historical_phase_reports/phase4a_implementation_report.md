# Phase 4A Implementation Report — Backend Foundation & Alert Management

## 1. Summary & Architecture

Implemented a modular **FastAPI** backend in `src/wazuh_soar/api/` inside a dedicated Python 3.14 `.venv`, sitting directly on top of the verified Phase 3 Wazuh Indexer integration (`src/wazuh_soar/integration/`). **Zero changes** were made to Wazuh rules, Windows Agent config, Docker containers, or the ingestion pipeline.

```text
Wazuh Indexer (TLS) -> Phase 3 Integration (WazuhIndexerClient + AlertPoller)
                    -> Phase 4A FastAPI Backend (127.0.0.1:8000, X-API-Key)
                    -> SQLite (data/soar.db: alerts, poll_checkpoints, schema_migrations, alert_status_history)
```

### Files Created / Modified
- **Backend (`src/wazuh_soar/api/`):** `__init__.py`, `__main__.py`, `config.py`, `schemas.py`, `auth.py`, `database.py`, `alert_repository.py`, `alert_service.py`, `app.py`, `routes/__init__.py`, `routes/health.py`, `routes/alerts.py`.
- **Dependencies & config:** [requirements.txt](../requirements.txt) (pinned: `fastapi==0.170.3`, `pydantic==2.14.4`, `uvicorn==0.58.0`, `httpx==0.29.0`, `cryptography==51.0.1`), [.env.example](../.env.example), [README.md](../README.md).
- **Tests & verification:** [test_api_phase4a.py](../tests/test_api_phase4a.py), [verify_phase4a_live.py](../scripts/verify_phase4a_live.py), [inspect_soar_db.py](../scripts/inspect_soar_db.py).
- **Database backup (created before migration):** `backups/soar.db.bak.20261230_030137` (SHA-256 `0e2690ea085a1ea594312c1674dbb009cb0da61ef6513cb0c6a483d942f2040c`).

## 2. Database Preservation & Safe Additive Migration

Existing Phase 3 tables (`alerts`, `poll_checkpoints`) and all `3` Phase 2 rows were preserved with **no `DROP TABLE` and no `ALTER TABLE`**. Migration `1` (`phase4a_status_history`) added only:
1. `schema_migrations(version PK, name, applied_at)` — version tracking for Phases 4B–4D.
2. `alert_status_history(id PK, alert_identity FK, previous_status, new_status, changed_by, reason, changed_at)` — immutable analyst triage log so `PATCH` never modifies `raw_json` or original Wazuh fields.

## 3. Endpoints & Security Controls

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /api/v1/health` | Public | Reports API health, SQLite status/count/schema version, and safe Indexer connectivity (never leaks passwords or keys) |
| `GET /api/v1/alerts` | `X-API-Key` | Paginated (`limit`/`offset`) list; filters: `min_level`, `max_level`, `rule_id`, `rule_group`, `agent_name`, `source_computer`, `status`, `mitre_id`, `event_from`/`event_to`, `indexed_from`/`indexed_to` |
| `GET /api/v1/alerts/{alert_id}` | `X-API-Key` | Full normalized alert, untouched `raw_alert`, and `status_history` (`404` if missing) |
| `PATCH /api/v1/alerts/{alert_id}` | `X-API-Key` | Updates `status` (`new`, `acknowledged`, `investigating`, `closed`) + `analyst`/`reason`; appends `alert_status_history` row in the same transaction |
| `POST /api/v1/alerts/sync` | `X-API-Key` | Reuses Phase 3 `AlertPoller`; defaults to `rule_groups: ["sysmon_replay"]` (`SOAR_SYNC_RULE_GROUPS`) so background SCA checks are excluded unless explicitly overridden |

**Security:** Bound to `127.0.0.1:8000` by default; fail-closed `X-API-Key` using `hmac.compare_digest` (`503` if unset, `401` if invalid/missing); wildcard CORS rejected; parameterized SQL everywhere; Indexer credentials never returned to clients.

## 4. Verification Results

### Automated Test Suite (`.venv`)
`python -m unittest discover -s tests -v` → **`Ran 20 tests in 1.442s — OK`** (`0` failed, `0` skipped), covering:
- Phases 1 & 3 tests (including all 3 live TLS/auth/invalid-CA Indexer tests).
- Health check (no secrets leaked), `X-API-Key` auth (`401`/`503`), wildcard CORS rejection.
- Idempotent safe migration & preservation of Phase 3 rows/checkpoints.
- Sync deduplication, pagination, all filters, `event_timestamp` vs `indexed_timestamp` separation, `agent_name` vs `source_computer` separation.
- `PATCH` status history + untouched `raw_alert` + `404`/`422` validation errors.

### Live End-to-End Verification (`scripts/verify_phase4a_live.py`)
- `GET /api/v1/health`: `status="ok"`, DB `ok` (`alerts_count=3`, `schema_version=1`), Indexer `ok` (`cluster_name="wazuh-cluster"`, `tls_verified=true`).
- `POST /api/v1/alerts/sync` (**Sync #1**): `rule_groups_applied=["sysmon_replay"]`, `window_start="2026-12-29T08:52:16.116000Z"`, `fetched_count=17`, **`inserted_count=14`**, `duplicate_count=3`, **`total_alerts_in_db=17`**.
- `POST /api/v1/alerts/sync` (**Sync #2**, 300s overlap): `window_start="2026-12-29T18:49:32.116000Z"`, `fetched_count=14`, **`inserted_count=0`**, `duplicate_count=14`, **`total_alerts_in_db=17`** (note: the 3 Phase 2 alerts from 10 hours earlier fall outside the 300s overlap window, proving incremental polling works efficiently).
- `GET /api/v1/alerts/{id}` (`100117` TaskMgr dump): returned full `raw_alert`, `mitre_ids=["T1003.001"]`, `event_timestamp="2021-02-03T21:34:57.927792400Z"`, `indexed_timestamp="2026-12-29T18:54:31.944Z"`.
- Unauthenticated `GET /api/v1/alerts`: **`HTTP 401`**.

## 5. Known Notes & Limitations
- `StarletteDeprecationWarning` from `fastapi.testclient` noting `httpx` vs `httpx2` — harmless test-only warning.
- `.env` is **not** auto-created (keeps real credentials out of disk/git); copy `.env.example` to `.env` before running `python -m wazuh_soar.api`.
- Live `PATCH` was verified on a temporary copy of `soar.db` during `unittest` so all `17` real alerts in `data/soar.db` remain cleanly at `status="new"`.
- Phase 4B (incidents & correlation), 4C (investigation workspace), 4D (simulated response playbooks), and Phase 5 (React frontend) have **not** been started.
