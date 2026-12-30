# Architecture Evolution Report & Revised Master Roadmap

**Project:** `C:\Projects\wazuh-soar`  
**Date:** 2026-12-30  
**Status:** **ARCHITECTURE REVIEW ONLY — NO IMPLEMENTATION STARTED (STOPPED FOR APPROVAL)**  
**Scope:** Evolving the existing Wazuh-integrated SOAR platform into an integrated two-module product: **Attack Lab** (Historical Replay + Synthetic Attack Simulation) and **SOC Console** (real Wazuh detection + SOAR backend + simulated asset response).

---

## Executive Summary

Your existing codebase (Phases 1–5D) is **structurally well-suited** for this evolution — **no rewrite is needed**. Three empirical discoveries from inspecting the actual source code and live alert outputs confirm this:

1. **Custom Wazuh rules `100100–100142` match strictly on JSON-decoded `win.system.channel` and `win.system.providerName`** — they do *not* restrict on file path or `soar_replay`. Synthetic Sysmon-shaped JSONL events will trigger the exact same real Wazuh detection pipeline with **zero rule changes** for Event IDs `1`, `8`, `10`, and `11`.
2. **Custom provenance metadata survives Wazuh's JSON decoder intact** into `wazuh-alerts-4.x-*` (verified directly in [phase3_6a_live_alerts.json](file:///C:/Projects/wazuh-soar/docs/phase3_6a_live_alerts.json), where `data.soar_replay.*` is preserved verbatim — though note the Wazuh JSON decoder stringifies integers and booleans like `"start_line": "902"` and `"is_multiline": "false"`).
3. **Phase 4D's response orchestration (`response_actions`, approvals, separation of duties, atomic `BEGIN IMMEDIATE` execution lock, append-only history) is ready to drive a simulated asset inventory** with additive database tables and zero weakening of existing safeguards.

Only targeted, **additive** extensions are recommended: a backend telemetry delivery service with mutex/locking, `simulation_runs` + `simulated_assets` tables, nullable provenance columns on `alerts`, fixing the minor `EID 1`/`EID 11` image normalization gap, and evolving the frontend sidebar into **Attack Lab** and **SOC Console**.

---

## A. Current Architecture (Verified Actual State)

Every fact below was verified directly from disk source code, live SQLite schema inspection, and captured Wazuh Indexer output (not solely from prior reports).

### 1. Component Inventory

| Layer | Actual Location | Verified Status | Notes / Minor Gaps Discovered |
|---|---|---|---|
| **Historical dataset** | `C:\Projects\attack_data\datasets\attack_techniques\T1003.001\atomic_red_team\` | 12 files present | Primary `windows-sysmon.log` (`14,235,927` bytes) + `windows-sysmon_creddump.log` (`65,428` bytes) + `createdump_windows-sysmon.log` (`10,636` bytes). **Other files** (`windows-security.log`, `windows-powershell.log`, `windows-system.log`, `crowdstrike_falcon.log`, `.zip`, `.yml`) are *not* Sysmon XML. |
| **Phase 1 Parser & Replay** | [parser.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/parser.py), [normalizer.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/normalizer.py), [replay.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/replay.py), [config.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/config.py) | Working (CLI/library) | Safe streaming XML parser (handles multiline + blocks DTD/ENTITY), nanosecond sort key, SHA-256 staging copy, `ReplayConfig` with `pause_event` & `state.json`. **Gaps:** single hardcoded `DEFAULT_DATASET_PATH`, no run ID/mode in `soar_replay`, no file-level mutex for concurrent writers, not yet wired to FastAPI. |
| **Ingestion Endpoint** | `C:\Projects\wazuh-soar\ingest\sysmon_replay.jsonl` (`38,741` bytes) | Live, monitored by `WazuhSvc` (`GooningMachine`, ID `001`) | `log_format=json` in `ossec.conf`. Wazuh JSON decoder stringifies scalar JSON values under `data.*`. |
| **Wazuh Custom Rules** | [phase3_6_rules_candidate.xml](file:///C:/Projects/wazuh-soar/wazuh/rules/phase3_6_rules_candidate.xml) (deployed live as `/var/ossec/etc/rules/local_sysmon_replay_rules.xml`) | Active (19 rules, `100100–100142`) | Covers EID `1`, `8`, `10`, `11` only. **Does not yet cover** EID `3` (network), `12`/`13` (registry), or non-LSASS PowerShell EID `1`. Note: header comment in candidate file still reads *"OFFLINE CANDIDATE ONLY"* (stale comment). |
| **Wazuh Docker Stack** | `C:\Projects\wazuh-docker` (verified present) | Manager + Indexer + Dashboard `4.14.9` | Strict TLS verified (`root-ca.pem` + `WAZUH_INDEXER_TLS_SERVER_NAME=wazuh.indexer` + legacy keyUsage flag). |
| **Phase 3 Indexer Integration** | [query.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/integration/query.py), [poller.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/integration/poller.py), [normalizer.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/integration/normalizer.py), [storage.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/integration/storage.py) | Working | Overlapping `search_after` poller on `@timestamp` + `_id`, `INSERT OR IGNORE` preserving analyst `status` & `raw_json`. **Gaps:** (1) `source_image`/`target_image` omit EID 1 `image` & EID 11 `targetFilename`; (2) no extracted `run_id` / `source_mode` / `fingerprint` columns; (3) `storage.py` lacks `PRAGMA busy_timeout=5000;`. |
| **SQLite Database** | `C:\Projects\wazuh-soar\data\soar.db` | Schema **v4** (12 tables, 6 append-only triggers) | `alerts: 17`, `poll_checkpoints: 1`, `incidents: 0`, `response_actions: 0`. Tables: `alerts`, `alert_status_history`, `poll_checkpoints`, `schema_migrations`, `incidents`, `incident_alerts`, `incident_notes`, `incident_note_history`, `incident_findings`, `incident_audit_log`, `response_actions`, `response_action_history`, `response_approvals`. (Triggers enforce append-only on `incident_audit_log`, `response_action_history`, `response_approvals`.) |
| **Phase 4A–4D FastAPI Backend** | `src/wazuh_soar/api/` (`app.py` v`0.4.0d`) | Working (44 tests: 41 pass, 3 env-skipped) | Fail-closed `X-API-Key` (`api_key_client`), CORS allows `localhost:5173` & `127.0.0.1:5173`. Complete Alert, Incident, Correlation, Investigation & Simulated Response APIs. **Minor discrepancies:** (1) `HealthResponse.version` defaults to `"0.4.0a"` while `app.py` is `"0.4.0d"`; (2) `health.py` computes `overall="ok"` from DB only even when Indexer is unconfigured/unreachable; (3) `C:\Projects\wazuh-soar\.env` does not exist yet on disk. |
| **Phase 5A–5D Frontend** | `C:\Projects\wazuh-soar\frontend\` (React 19, TS 5.8, Vite 6.4, Router 7.5) | Working (33/33 Vitest pass, `650ms` build) | Functional: `/` Overview, `/alerts` & `/alerts/:id`, `/incidents` & `/incidents/:id` + Correlation tab, `/investigations` & `/incidents/:id/investigation` (Timeline, Evidence, Notes, Findings, Audit Log). **Incomplete:** `/response` is still the Phase 5E placeholder. |
| **Version Control** | `C:\Projects\wazuh-soar\.git` | **False** (not a git repo) | **Operational note:** No git history exists yet; timestamped file/DB backups under `backups/` are currently the sole rollback mechanism. |

### 2. Verified Current Runtime Reality
- All `17` stored alerts come from controlled replays (`Phase 2` + `Phase 3.6A`) with `agent.name = "GooningMachine"` and `source_computer` in `{win-dc-807.attackrange.local, win-dc-262.attackrange.local}`.
- Note also: `staging/windows-sysmon.staging.log` (`14,235,927` bytes) already matches `windows-sysmon.log`.
- `staging/` holds multiple prior test artifacts (`phase2_*`, `phase3_5_*`, `phase3_6a_*`, `replay_lsass_sample.jsonl`).

---

## B. Target Architecture (Attack Lab + SOC Console)

### 1. Component Architecture

```mermaid
flowchart TD
    subgraph UI["Frontend (React 19 + TypeScript + Vite)"]
        AL["Attack Lab UI (NEW)"]
        SOC["SOC Console UI (Phases 5A-5D + Evolved 5E)"]
    end

    subgraph API["FastAPI Backend (src/wazuh_soar/api/)"]
        AUTH["X-API-Key Auth Guard"]
        SIMSVC["Simulation & Replay Service (NEW)"]
        GEN["Synthetic Sysmon Generator (NEW)"]
        REPLAY["Historical Replay Engine (Extended Phase 1)"]
        DELIV["Serialized Telemetry Delivery Service (NEW)"]
        SOAR["SOAR Core (Alerts, Incidents, Correlation, Investigation)"]
        RESP["Response Orchestrator (Phase 4D + Asset Integration)"]
        ASSETS["Simulated Asset Service (NEW)"]
        POLL["Alert Poller & Normalizer (Phase 3 + Provenance)"]
    end

    subgraph DATA["Local Persistence"]
        DS["Read-Only Splunk attack_data"]
        DB[("SQLite data/soar.db (Additive Migrations v5-v6)")]
        INGEST["ingest/sysmon_replay.jsonl (Locked Single Writer)"]
    end

    subgraph WAZUH["Real Wazuh 4.14.9 Pipeline (Unchanged Core)"]
        AGENT["Windows Agent: GooningMachine (001)"]
        MGR["Wazuh Manager (Rules 100100-100199)"]
        IDX["Wazuh Indexer (wazuh-alerts-4.x-*)"]
    end

    AL --> AUTH
    SOC --> AUTH
    AUTH --> SIMSVC
    AUTH --> SOAR
    AUTH --> RESP
    AUTH --> ASSETS

    SIMSVC --> GEN
    SIMSVC --> REPLAY
    DS --> REPLAY
    GEN --> DELIV
    REPLAY --> DELIV
    SIMSVC --> DB
    SIMSVC --> ASSETS
    DELIV --> INGEST

    INGEST --> AGENT
    AGENT --> MGR
    MGR --> IDX
    IDX -->|"Strict TLS + search_after"| POLL
    POLL --> DB

    SOAR --> DB
    RESP --> DB
    RESP -->|"Transactional Asset State Updates"| ASSETS
    ASSETS --> DB
```

### 2. End-to-End Provenance & Closed-Loop Data Flow

```mermaid
sequenceDiagram
    participant U as User / Analyst
    participant AL as Attack Lab UI
    participant BE as FastAPI Backend
    participant DB as SQLite (soar.db)
    participant FILE as sysmon_replay.jsonl
    participant WZ as Wazuh Agent -> Manager -> Indexer
    participant SOC as SOC Console UI

    U->>AL: Select Historical Dataset OR Synthetic Scenario
    AL->>BE: POST /api/v1/lab/runs (mode, scenario/dataset, params)
    BE->>DB: Create simulation_run (run_id, status=running) + register simulated_assets
    BE->>DB: Persist generated_telemetry rows (event_seq, fingerprint, event_time)
    BE->>FILE: Append Sysmon JSONL + soar_provenance (run_id, mode, ref_id, seq)
    FILE-->>WZ: Real Wazuh Agent reads JSONL -> Manager applies rules 100100-100199 -> Indexer stores alert
    U->>SOC: Sync alerts (POST /api/v1/alerts/sync)
    SOC->>BE: Poll Indexer (strict TLS)
    BE->>DB: Upsert alerts w/ run_id, source_mode, source_ref_id, raw_json untouched
    U->>SOC: Correlate -> Create Incident -> Investigate (Notes/Findings/Timeline/Audit)
    U->>SOC: Request Response (e.g. isolate_host) -> Second Analyst Approves -> Execute
    BE->>DB: Atomic claim (executing) -> update simulated_assets.status='isolated' + ledger + audit
    SOC-->>U: Cross-link Incident <-> Alerts <-> Simulation Run <-> Simulated Assets
```

**Core invariant preserved:** Generated or replayed telemetry **never** writes directly into `alerts`. Every alert in `soar.db` must originate from actual Wazuh Manager rule evaluation and Wazuh Indexer retrieval.

---

## C. Gap Analysis (Every Existing Component)

| Component | Classification | Reasoning |
|---|---|---|
| **Original `attack_data` directory** | **Keep unchanged** | Read-only source of truth for regression testing and historical evaluation. |
| **Phase 1 XML parser (`parser.py`)** | **Keep unchanged** | Already handles single-line + multiline XML, DTD/ENTITY rejection, and malformed record reporting with zero failures across 7,960 events. |
| **Phase 1 normalizer (`normalizer.py`)** | **Extend with new functionality** | Keep `to_normalized_dict()` and `to_wazuh_json()` intact; add optional `soar_provenance` parameter (`run_id`, `mode`, `dataset_id`, `event_seq`, `synthetic`) alongside existing `soar_replay` for backward compatibility. |
| **Phase 1 replay (`replay.py`)** | **Keep with modifications** | Keep core chronological ordering, speed/delay cap, filtering, and dedup logic; wrap inside a DB-tracked `SimulationService` + mutex-protected `TelemetryDeliveryService` so runs support start/stop, progress tracking, and multi-dataset selection (not just `DEFAULT_DATASET_PATH`). |
| **Phase 1 CLI config (`config.py`)** | **Extend with new functionality** | Add dataset directory discovery (`SOAR_DATASET_ROOT`) while preserving `DEFAULT_DATASET_PATH`. |
| **Windows Agent `ossec.conf` (`GooningMachine`)** | **Keep unchanged** *(initially)* | Existing `log_format=json` monitor on `ingest/sysmon_replay.jsonl` is empirically verified. Option B (second `sysmon_synthetic.jsonl` file) is optional later — see Section G. |
| **Wazuh Manager rules `100100–100142`** | **Keep unchanged** *(extend later)* | Existing rules already fire on ANY Sysmon-shaped JSON with `Microsoft-Windows-Sysmon/Operational`. Only add **new** rules in `100150–100199` when synthetic scenarios introduce EID `3`/`12`/`13` or non-LSASS PowerShell detections; update stale header comment in candidate file. |
| **Wazuh Indexer client & query (`indexer_client.py`, `query.py`, `deduplication.py`, `poller.py`)** | **Keep unchanged** | Strict TLS, `search_after`, overlap checkpointing, and `index::doc_id` deduplication already handle both historical and synthetic alerts cleanly (since `@timestamp` is ingestion time). |
| **Phase 3 alert normalizer (`integration/normalizer.py`)** | **Keep with modifications** | Extract `source_image` fallback (`eventdata.image` for EID 1), `target_image` fallback (`eventdata.targetFilename` for EID 11), plus extract optional provenance (`run_id`, `source_mode`, `source_ref_id`, `event_fingerprint`) from `data.soar_provenance` / legacy `data.soar_replay`. |
| **Phase 3 alert storage (`integration/storage.py`)** | **Keep with modifications** | Add `PRAGMA busy_timeout=5000;` (fixes existing concurrency gap) and include the 4 nullable provenance columns in `INSERT OR IGNORE` (preserving `status` & `raw_json` on conflict). |
| **Phase 4A Alert API & `health.py`** | **Keep with modifications** | Add optional `run_id` / `source_mode` query filters on `GET /api/v1/alerts`; fix `HealthResponse.version` default mismatch (`0.4.0a` → match `app.py`); add explicit `indexer_status` reflection in health summary (optional). Keep all existing endpoints intact. |
| **Phase 4B Incidents & Correlation** | **Keep with modifications** | Keep all M:N links, severity/priority separation, and deterministic correlation engine. Add derived `simulation_run_ids` (from linked alerts) in incident responses and optionally warn/avoid cross-run correlation only if analyst toggles it (default: correlate on telemetry, display provenance clearly!). |
| **Phase 4C Investigation Workspace API** | **Keep with modifications** | Keep notes, revision history, findings, append-only audit log, and timeline. Enrich timeline `security_event` metadata & evidence items with `run_id` / `source_mode` / `source_ref_id` when present (preserving `null` when absent). |
| **Phase 4D Response Catalog & Repository** | **Keep with modifications** | Preserve **all** safeguards (static catalog, `requires_approval=True`, self-approval block, `VALID_TRANSITIONS`, `BEGIN IMMEDIATE` atomic claim, append-only `response_action_history` & `response_approvals`, `incident_audit_log`). Extend with optional `target_asset_id` / `run_id` linkage and real transactional state updates against `simulated_assets`. |
| **Phase 4D Simulation Engine (`response_engine.py`)** | **Extend with new functionality** | Keep deterministic pure-Python handlers as default/fixture path; add transactional `AssetService` execution mode so approved actions mutate the simulated asset inventory (`isolated`, `disabled`, `terminated`, `quarantined`, `blocked`, forensic record) while continuing to return `simulation: true` and `real_endpoint_modified: false`. |
| **Frontend Shell (`AppLayout.tsx`, `AppRoutes.tsx`, `client.ts`, `ApiKeyContext.tsx`)** | **Keep with modifications** | Reuse `apiRequest<T>`, `ApiKeyContext`, dark SOC tokens/styles. Group sidebar navigation into **Attack Lab** and **SOC Console** sections. |
| **Frontend `OverviewPage` & Phases 5B–5D** | **Extend with new functionality** | Keep all working pages intact; add provenance badges (`Historical Replay` / `Synthetic Simulation` / `Legacy Replay`), `run_id` filter on Alerts, cross-links from Alert/Incident → Simulation Run, and `Response` + `Simulated Assets` links. |
| **Frontend `/response` Placeholder (`PlaceholderPage.tsx`)** | **Replace** | Replace placeholder with full SOC Console Response Management, Approvals Queue, Execution History & Simulated Asset Inventory UI. |
| **Legacy `staging/replay_lsass_state.json` & ad-hoc scripts** | **Deprecate** *(do not delete)* | Superseded for interactive runs by DB-tracked `simulation_runs` and `generated_telemetry`; keep existing scripts/outputs archived as historical evidence. |

---

## D. Earlier Phase Reassessment (Phases 1–5D)

- **Phase 1 (Parser, Normalizer, Replay):** Keep `parser.py` and `validator.py` completely unchanged. Only extend `normalizer.py` (optional `soar_provenance` block) and refactor `replay.py` to accept a dataset catalog entry + delivery sink callback + stop event + lock.
- **Phase 2 (Wazuh JSONL Ingestion & Rules):** No live agent/Docker change required initially. Re-verify `soar_provenance` round-trip with `wazuh-logtest` and a 1-event synthetic smoke test before enabling full Attack Lab runs.
- **Phase 3 (Indexer Integration):** Justified targeted edits: fix `EID 1`/`EID 11` `source_image`/`target_image` extraction, parse `soar_provenance` (with fallback to legacy `soar_replay` → `source_mode = "historical_replay"`), add `PRAGMA busy_timeout=5000;` in `storage.py`.
- **Phase 4A (Alerts API & Health):** Additive filters (`run_id`, `source_mode`) + fix `HealthResponse.version` mismatch.
- **Phase 4B (Incidents & Correlation):** No breaking changes. Add derived `run_ids` array on incident detail responses (via SQL join on `incident_alerts` → `alerts`, zero duplication). Consider documenting cross-run correlation behavior explicitly (two synthetic runs targeting the same host within 300s *could* correlate unless analysts inspect provenance — showing `source_mode` & `run_id` on correlation cards prevents confusion!).
- **Phase 4C (Investigation Workspace):** No schema change needed. Include `source_mode`/`run_id`/`source_ref_id` in `/evidence` and `/timeline` metadata.
- **Phase 4D (Response Orchestration):** Evolve `response_engine.py` to apply real DB mutations to `simulated_assets` (keeping fixture-only execution intact when no `asset_id` is targeted, for backward-compatible unit tests). Keep every approval/SoD/concurrency/audit guardrail unchanged.
- **Phases 5A–5D (Frontend):** Zero rewrite. Evolve sidebar into two labeled groups (**Attack Lab** / **SOC Console**), add small provenance badges & cross-links to existing Alert, Incident, and Investigation views.

---

## E. Revised Dependency-Aware Master Phase Plan

Infrastructure phases (**E1–E4**) are cleanly separated from frontend phases (**E5–E6**) and final evaluation (**E7**).

### Phase E1 — Provenance, Delivery Service & Data Foundation (Backend + DB)
- **Objective:** Establish `simulation_runs`, `generated_telemetry`, locked JSONL telemetry delivery, and alert provenance ingestion.
- **Scope:** Migration 5 (`simulation_runs`, `generated_telemetry`, nullable provenance columns on `alerts`), `TelemetryDeliveryService` (mutex + atomic line append + dedup + failure tracking), dataset catalog helper (`windows-sysmon.log`, `windows-sysmon_creddump.log`, `createdump_windows-sysmon.log`), `integration/normalizer.py` & `storage.py` updates, `GET /api/v1/alerts` `run_id`/`source_mode` filters, `HealthResponse.version` fix.
- **Wazuh changes:** None (verify `soar_provenance` round-trip via `wazuh-logtest`).
- **Tests:** Concurrent writer serialization, malformed/partial delivery tracking, provenance extraction (both `soar_provenance` and legacy `soar_replay`), EID 1/11 normalization, migration backup + idempotency + existing 17 alerts preserved (`raw_json` SHA-256 unchanged).
- **Acceptance Criteria:** Two test writes do not interleave; `alerts` stores `run_id`/`source_mode`/`source_ref_id`; existing 44 backend tests pass + new E1 tests pass.
- **Dependencies:** Approved `architecture_evolution_report.md`; DB backup.
- **Risks:** Legacy `soar_replay` rows lack `run_id` (handled cleanly as `source_mode='historical_replay'`, `run_id=null`).

### Phase E2 — Historical Replay Engine API (Backend)
- **Objective:** Expose controlled historical replay through FastAPI while keeping the original `attack_data` strictly read-only.
- **Scope:** `GET /api/v1/lab/datasets`, `GET /api/v1/lab/datasets/{dataset_id}`, `POST /api/v1/lab/replays` (start bounded batch/dataset run with `speed`, `max_delay_seconds`, `limit`, `offset`, `event_ids`, `only_lsass_target`), `POST /api/v1/lab/runs/{run_id}/stop`, `GET /api/v1/lab/runs`, `GET /api/v1/lab/runs/{run_id}`, `GET /api/v1/lab/runs/{run_id}/telemetry`, `GET /api/v1/lab/runs/{run_id}/alerts`.
- **Database changes:** None beyond E1.
- **Wazuh changes:** None.
- **Tests:** Read-only hash invariance on `attack_data`, replay speed/limit/stop, duplicate fingerprint skipping, run-to-alert linkage via real Indexer sync on a small 3-event batch.
- **Acceptance Criteria:** Starting a small historical replay creates a DB run, delivers JSONL via `TelemetryDeliveryService`, stops safely, and links resulting Wazuh alerts back to `run_id`.
- **Dependencies:** E1.
- **Risks:** Background thread lifecycle inside Uvicorn (mitigate with clean daemon/shutdown `threading.Event` and bounded runs — no Celery/Redis needed for local academic single-node use).

### Phase E3 — Synthetic Attack Simulation Engine & Initial Scenarios (Backend)
- **Objective:** Generate realistic, deterministic, Sysmon-shaped telemetry tagged `synthetic_simulation` that exercises real Wazuh rules `100100–100142`.
- **Scope:** New `src/wazuh_soar/simulation/` package with static scenario catalog (start with **4 well-crafted scenarios** exercising existing live rules: `T1003.001` LSASS Access via Tool, `T1003.001` TaskMgr Memory Dump Chain [EID 10 + EID 11], `T1003.001/T1055` LSASS Remote Thread Injection [EID 10 + EID 8], `T1003.001` Credential Dumping Command Line [EID 1]), parameter customization (simulated host, simulated user, process image/PID, timing spacing), `POST /api/v1/lab/simulations`, `GET /api/v1/lab/scenarios`, `GET /api/v1/lab/scenarios/{scenario_id}`.
- **Database changes:** None beyond E1 (stores runs in `simulation_runs` and telemetry in `generated_telemetry`).
- **Wazuh changes:** **Zero** changes needed for the initial 4 scenarios. Optional later additive rule pack (`100150–100169`) in `local_sysmon_replay_rules.xml` if adding EID 13 (registry) or EID 3 (network) scenarios — requires backup, `wazuh-logtest`, `wazuh-analysisd -t`, and approval.
- **Tests:** Schema compatibility check of every scenario against `wazuh-logtest` (offline) + live 1-scenario end-to-end delivery → Wazuh Manager alert → Indexer → Poller → `alerts` linked to `run_id`; confirm zero real OS commands executed.
- **Acceptance Criteria:** Every initial scenario emits valid Sysmon-shaped JSON, triggers the expected real Wazuh rule IDs, carries `soar_provenance.synthetic="true"`, and links back to its `run_id`.
- **Dependencies:** E1 (and optionally E2 for shared run endpoints).
- **Risks:** Synthetic fields failing a PCRE2 rule regex (mitigated by mandatory `wazuh-logtest` validation per scenario).

### Phase E4 — Simulated Asset Inventory & Response Orchestration Redesign (Backend + DB)
- **Objective:** Give Phase 4D's real approval/orchestration workflow real database effects against a **simulated asset inventory**.
- **Scope:** Migration 6 (`simulated_assets` + append-only `simulated_asset_events` ledger + nullable `run_id` / `target_asset_id` columns on `response_actions`), `asset_repository.py`, `asset_service.py`, `GET /api/v1/assets`, `GET /api/v1/assets/{asset_id}` (+ event history), `POST /api/v1/assets` (manual fixture creation for testing without simulation runs), automatic asset registration when synthetic scenarios run (and optional opt-in registration from historical replay metadata), update `response_engine.py` + `response_repository.py` to execute approved actions transactionally against `simulated_assets` while preserving **every** Phase 4D safeguard (approval, SoD, state machine, `BEGIN IMMEDIATE`, append-only history/approvals/audit).
- **Wazuh changes:** None.
- **Tests:** Full Phase 4D regression + asset mutation tests (all 6 actions), concurrent execution updating asset state exactly once, rollback if asset update fails, testing response workflow with manual fixture asset (no simulation run required), explicit `simulation: true` + `real_endpoint_modified: false`.
- **Acceptance Criteria:** Approving and executing `isolate_host` transitions the simulated host to `isolated` in SQLite atomically with `simulated_asset_events`, `response_action_history`, and `incident_audit_log`; zero real endpoint modification occurs.
- **Dependencies:** E1 (for `run_id` linkage; can run in parallel with E2/E3 once E1 lands!).
- **Risks:** Existing `response_actions` records without `target_asset_id` (keep nullable; fallback cleanly to Phase 4D pure-JSON result when no asset record is attached).

### Phase E5 — Frontend Shell Evolution & Attack Lab UI (Frontend)
- **Objective:** Organize navigation into **Attack Lab** and **SOC Console** and build the interactive Attack Lab pages.
- **Scope:** Sidebar section headers (keeping all existing 5A–5D routes working!), Attack Lab Overview, Historical Dataset Library & Replay Workspace, Synthetic Scenario Library & Configuration/Execution Workspace, Simulation Run History & Detail (showing linked generated telemetry, downstream Wazuh alerts, and related SOAR incidents).
- **Backend / DB / Wazuh changes:** None.
- **Tests:** Vitest component tests for dataset selection, replay start/stop/status, synthetic scenario validation, clear *"Synthetic — No Real Attack Executed"* and *"Historical Replay — Original Timestamp Preserved"* banners, run→alert→incident cross-navigation.
- **Acceptance Criteria:** Full build + Vitest pass; zero hardcoded mock runs.
- **Dependencies:** E2, E3.
- **Risks:** Polling frequency for running simulations (use modest 2–3s polling only while `status === 'running'`, stop on completion).

### Phase E6 — SOC Console Completion: Response, Approvals, Assets & Cross-Links (Frontend)
- **Objective:** Replace the final `/response` placeholder and close the visual loop between Attack Lab and SOC Console.
- **Scope:** Response Management & Request Creation (from Incident Detail / Alert Detail / Response Center), Approvals Queue (enforcing visible separation-of-duties warning), Execution History, Simulated Asset Inventory (`/assets` showing current state `active|isolated|disabled|terminated|quarantined|blocked` + append-only event ledger + linked `run_id`), provenance badges (`Historical Replay` / `Synthetic Simulation`) on Alerts, Incidents, Correlation cards, and Investigation Timeline/Evidence, plus optional `run_id` filter on `/alerts`.
- **Backend / DB / Wazuh changes:** None.
- **Tests:** Vitest tests for request→self-approval blocked→peer approve→execute→asset state updated, rejection/cancellation, explicit *"Simulated Asset Effect — No Real Endpoint Modified"* badges, cross-links back to Attack Lab runs.
- **Acceptance Criteria:** All sidebar routes implemented (zero remaining placeholders); full Vitest + `tsc -b && vite build` pass.
- **Dependencies:** E4, E5.
- **Risks:** Clarifying simulated identity caveat clearly on Approvals screen.

### Phase E7 — End-to-End Closed-Loop Validation & Full 7,960-Event Evaluation
- **Objective:** Validate the entire integrated product end-to-end and run controlled evaluation of the complete 7,960-event historical T1003.001 dataset.
- **Scope:** Full live pipeline checks (synthetic + historical), alert volume/performance measurements, SQLite index tuning if needed (e.g., `rule_id`, `event_id`, `run_id`), regression report separating source events / delivered events / Wazuh alerts / incidents / response actions / simulated asset changes.
- **Dependencies:** E1–E6 + explicit user approval before running full 7,960-event replay.

---

## F. Proposed Additive Data Model (Migrations 5 & 6)

All changes are **strictly additive** (`CREATE TABLE IF NOT EXISTS`, `ALTER TABLE ... ADD COLUMN` for nullable columns only) with timestamped DB backups + SHA-256 verification before each migration. No existing table is dropped or recreated.

### Migration 5 (`e1_simulation_runs_and_provenance`)

#### 1. `simulation_runs`
| Column | Type | Constraints | Purpose |
|---|---|---|---|
| `run_id` | `TEXT` | `PRIMARY KEY` | `RUN-YYYYMMDD-XXXXXXXX` |
| `run_type` | `TEXT` | `NOT NULL CHECK (run_type IN ('historical_replay', 'synthetic_simulation'))` | Strictly separates both modes |
| `source_ref_id` | `TEXT` | `NOT NULL` | Dataset ID (e.g., `t1003_001_windows_sysmon`) or Scenario ID (e.g., `syn_taskmgr_lsass_dump`) |
| `source_name` | `TEXT` | `NOT NULL` | Display name captured at run time |
| `config_json` | `TEXT` | `NOT NULL DEFAULT '{}'` | Speed, limit, offset, simulated host/user, params |
| `status` | `TEXT` | `NOT NULL CHECK (status IN ('queued', 'running', 'paused', 'stopped', 'completed', 'partial_failure', 'failed'))` | Execution state |
| `created_by` | `TEXT` | `NOT NULL` | Claimed analyst/operator |
| `auth_principal` | `TEXT` | `NOT NULL` | Actual authenticated backend client (`api_key_client`) |
| `planned_events` | `INTEGER` | `NOT NULL DEFAULT 0` | Total planned events |
| `generated_events` | `INTEGER` | `NOT NULL DEFAULT 0` | Events produced/parsed |
| `delivered_events` | `INTEGER` | `NOT NULL DEFAULT 0` | Events successfully written to monitored JSONL |
| `skipped_duplicates` | `INTEGER` | `NOT NULL DEFAULT 0` | Deduplicated by fingerprint |
| `failed_events` | `INTEGER` | `NOT NULL DEFAULT 0` | Delivery/parse failures |
| `error_summary` | `TEXT` | nullable | Sanitized failure summary |
| `started_at` | `TEXT` | `NOT NULL` | UTC ISO-8601 |
| `ended_at` | `TEXT` | nullable | UTC ISO-8601 |
| `updated_at` | `TEXT` | `NOT NULL` | UTC ISO-8601 |

Indexes: `(run_type, started_at)`, `(status, started_at)`, `(source_ref_id)`.

#### 2. `generated_telemetry`
| Column | Type | Constraints | Purpose |
|---|---|---|---|
| `telemetry_id` | `TEXT` | `PRIMARY KEY` | `TEL-...` |
| `run_id` | `TEXT` | `NOT NULL FK -> simulation_runs(run_id)` | Originating run |
| `event_seq` | `INTEGER` | `NOT NULL` | Ordered step within run |
| `event_fingerprint` | `TEXT` | `NOT NULL` | SHA-256 fingerprint for dedup & alert matching |
| `event_id` | `TEXT` | nullable | Sysmon Event ID (`1`, `8`, `10`, `11`, ...) |
| `event_timestamp` | `TEXT` | nullable | Original/synthetic Sysmon event time (`systemTime`) |
| `generated_at` | `TEXT` | `NOT NULL` | Actual wall-clock generation/replay time |
| `source_computer` | `TEXT` | nullable | Simulated/historical host |
| `delivery_status` | `TEXT` | `NOT NULL CHECK (delivery_status IN ('pending', 'delivered', 'skipped_duplicate', 'failed'))` | Delivery outcome |
| `delivery_error` | `TEXT` | nullable | Error if delivery failed |
| `payload_json` | `TEXT` | `NOT NULL` | Exact JSONL payload written (excluding secrets) |
| `UNIQUE(run_id, event_seq)` | | | Prevents duplicate sequence slots |

Indexes: `(event_fingerprint)`, `(run_id, delivery_status)`.

#### 3. Additive nullable columns on `alerts` (zero data loss)
- `run_id TEXT NULL` — extracted from `data.soar_provenance.run_id`
- `source_mode TEXT NULL` — `'historical_replay'` | `'synthetic_simulation'` | `'native'` (fallback to `'historical_replay'` when legacy `data.soar_replay` is present)
- `source_ref_id TEXT NULL` — dataset ID or scenario ID
- `event_fingerprint TEXT NULL` — extracted from `data.soar_provenance.fingerprint` or `data.soar_replay.fingerprint`
- Index: `idx_alerts_run_id ON alerts(run_id)`, `idx_alerts_source_mode ON alerts(source_mode)`, `idx_alerts_event_fingerprint ON alerts(event_fingerprint)`.

*Why NO `run_id` column on `incidents`?* An incident can legitimately link alerts from **multiple** runs (or legacy alerts with no run). Deriving an incident's run provenance dynamically via `JOIN incident_alerts -> alerts.run_id` avoids duplication and drift!

*Why NO `historical_datasets` DB table initially?* Historical datasets are static files discovered safely from `SOAR_DATASET_ROOT` (allowlisted, read-only, SHA-256 verified) — storing a database copy would duplicate filesystem metadata. Run records store `source_ref_id` + `source_name` + dataset SHA-256 in `config_json`.

### Migration 6 (`e4_simulated_asset_inventory`)

#### 4. `simulated_assets`
Single clean polymorphic inventory table (avoids 5 nearly identical tables while preserving type-specific fields in `attributes_json`):
| Column | Type | Constraints | Purpose |
|---|---|---|---|
| `asset_id` | `TEXT` | `PRIMARY KEY` | `ASSET-YYYYMMDD-XXXXXXXX` |
| `asset_type` | `TEXT` | `NOT NULL CHECK (asset_type IN ('host', 'user', 'process', 'file', 'ip'))` | Asset category |
| `asset_key` | `TEXT` | `NOT NULL` | Stable normalized key (e.g., lowercase hostname, `DOMAIN\user`, `host:pid:image`, `host:path`, canonical IP) |
| `display_name` | `TEXT` | `NOT NULL` | Human-readable name |
| `run_id` | `TEXT` | nullable FK → `simulation_runs(run_id)` | Originating run (`NULL` for manual test fixtures) |
| `host_asset_id` | `TEXT` | nullable FK → `simulated_assets(asset_id)` | Parent simulated host for processes/files/accounts |
| `status` | `TEXT` | `NOT NULL` | `active` / `isolated` / `disabled` / `terminated` / `quarantined` / `blocked` / `forensics_collected` |
| `attributes_json` | `TEXT` | `NOT NULL DEFAULT '{}'` | Type-specific attributes (PID, GUID, SHA-256, domain, direction, etc.) |
| `is_simulated` | `INTEGER` | `NOT NULL DEFAULT 1 CHECK (is_simulated = 1)` | DB-enforced invariant |
| `created_at` | `TEXT` | `NOT NULL` | UTC ISO-8601 |
| `updated_at` | `TEXT` | `NOT NULL` | UTC ISO-8601 |
| `UNIQUE(asset_type, asset_key, run_id)` | | *(use normalized scope key if `run_id` NULL)* | Prevents accidental duplicate assets inside the same run |

#### 5. `simulated_asset_events` (Append-Only Ledger)
Protected by `BEFORE UPDATE` & `BEFORE DELETE` triggers matching `incident_audit_log`:
- `event_id` (`INTEGER PK AUTOINCREMENT`), `asset_id` (`FK -> simulated_assets`), `response_id` (nullable `FK -> response_actions`), `run_id` (nullable), `previous_status`, `new_status`, `action_type`, `actor`, `auth_principal`, `details_json`, `occurred_at`.

#### 6. Additive nullable columns on `response_actions`
- `target_asset_id TEXT NULL` (optional reference to `simulated_assets.asset_id`)
- `run_id TEXT NULL` (optional reference to `simulation_runs.run_id`)

---

## G. Wazuh Integration Strategy

### Delivery Design Comparison

| Criterion | Option A: Locked Single Writer → Existing `ingest/sysmon_replay.jsonl` | Option B: Dedicated `ingest/sysmon_synthetic.jsonl` + 2nd `<localfile>` |
|---|---|---|
| Changes to `ossec.conf` / `WazuhSvc` restart | **None** | Requires elevated edit, backup & service restart |
| Physical file separation | Shared file, separated by `soar_provenance.mode` & `run_id` | Separate files & distinct Wazuh `location` field |
| Rule compatibility (`100100–100142`) | **Immediate** (rules don't filter on `location`) | Immediate |
| Concurrency safety | Backend `TelemetryDeliveryService` holds one `threading.Lock` | Still needs per-file locks |
| **Recommendation** | **Start here (Phases E1–E3)** — zero infra risk | Optional hardening upgrade later if physical separation is desired |

### Standardized Provenance Envelope (`soar_provenance`)

Alongside untouched native `win.system` and `win.eventdata`, emitted events carry:

```json
{
  "win": {
    "system": {
      "providerName": "Microsoft-Windows-Sysmon",
      "eventID": "10",
      "systemTime": "2026-12-30T04:30:00.0000000Z",
      "eventRecordID": "900001",
      "channel": "Microsoft-Windows-Sysmon/Operational",
      "computer": "sim-win-dc-01.lab.local",
      "securityUserID": "S-1-5-18"
    },
    "eventdata": {
      "sourceImage": "C:\\Tools\\procdump64.exe",
      "targetImage": "C:\\Windows\\system32\\lsass.exe",
      "grantedAccess": "0x1fffff",
      "callTrace": "C:\\Windows\\SYSTEM32\\dbgcore.dll+1234"
    }
  },
  "soar_provenance": {
    "run_id": "RUN-20261230-A1B2C3D4",
    "mode": "synthetic_simulation",
    "source_ref_id": "syn_lsass_procdump",
    "event_seq": "1",
    "synthetic": "true",
    "fingerprint": "<sha256>",
    "emitted_at": "2026-12-30T04:30:00.123456+00:00"
  },
  "soar_replay": {
    "fingerprint": "<sha256>",
    "source_file": "...",
    "start_line": 902,
    "end_line": 902,
    "is_multiline": false,
    "replayed_at": "..."
  }
}
```
*(For synthetic events, only `soar_provenance` is emitted — `soar_replay` is emitted only for historical replays, preserving backward compatibility with existing scripts/tests! All scalar provenance values are emitted as strings to match Wazuh's JSON decoder behavior cleanly.)*

### Distinguishing Modes & Identities
- **Historical Replay:** `soar_provenance.mode = "historical_replay"`, `synthetic = "false"`, original `systemTime` preserved verbatim (e.g., `2020-11-03` / `2021-02-03`), `emitted_at` = replay wall-clock time, `wazuh_indexed_timestamp` = Indexer time.
- **Synthetic Simulation:** `soar_provenance.mode = "synthetic_simulation"`, `synthetic = "true"`, `systemTime` = generated UTC timestamp, `emitted_at` = delivery time, `wazuh_indexed_timestamp` = Indexer time.
- **Host vs Collecting Agent:** `data.win.system.computer` is always the simulated/historical host (e.g., `sim-win-dc-01.lab.local` or `win-dc-262.attackrange.local`), whereas `agent.name` is always `GooningMachine` (collecting agent `001`).

---

## H. Response Architecture Redesign

Phase 4D's architecture is **already separated cleanly** into catalog (`response_catalog.py`), pure-Python handlers (`response_engine.py`), and transactional state machine (`response_repository.py`). We preserve every existing guarantee while upgrading the execution effect:

| Concern | Real Operation vs Simulated Effect |
|---|---|
| Request validation & static catalog | **Real backend operation** (Phase 4D unchanged) |
| Approval, rejection & self-approval block | **Real backend operation** (Phase 4D unchanged) |
| `BEGIN IMMEDIATE` atomic execution lock | **Real backend operation** (Phase 4D unchanged) |
| Append-only `response_action_history`, `response_approvals`, `incident_audit_log` | **Real backend operation** (Phase 4D unchanged) |
| Updating `simulated_assets.status` + inserting `simulated_asset_events` | **Real SQLite database operation** (NEW in Phase E4) |
| OS / Endpoint / Firewall / Active Directory changes | **NONE** (`simulation: true`, `real_endpoint_modified: false`) |

All 6 existing catalog actions map 1-to-1 to simulated asset effects:
- `isolate_host` → `host.status = 'isolated'`
- `disable_user` → `user.status = 'disabled'`
- `terminate_process` → `process.status = 'terminated'`
- `quarantine_file` → `file.status = 'quarantined'`
- `block_ip` → `ip.status = 'blocked'`
- `collect_forensics` → records forensic artifact metadata in `simulated_asset_events` (marks `forensics_collected` / appends record; never pretends real files were copied!)

Workflows remain **testable without a simulation run** via manually created fixture assets (or `target_asset_id = null` for Phase 4D backward compatibility).

---

## I. Testing & Validation Strategy

1. **Unit & Schema Tests (Offline, Temp DBs):**
   - `TelemetryDeliveryService` concurrency lock (2+ threads writing simultaneously → intact valid JSONL lines, zero interleaving).
   - Duplicate fingerprint skipping & partial delivery failure recording.
   - `integration/normalizer.py` extracting `soar_provenance`, legacy `soar_replay`, and EID 1/11 paths.
   - Every synthetic scenario validated against `wazuh-logtest` (asserting exact expected rule IDs, levels, and MITRE mappings).
   - Negative tests: malformed parameters, unknown scenarios, invalid state transitions, self-approval (`409`), duplicate execution under `threading.Barrier`, rollback on DB error, append-only trigger integrity.
   - Dataset invariance: SHA-256 check confirming `C:\Projects\attack_data` files are never modified.
2. **Live Pipeline Smoke Tests (Real Wazuh Stack, Controlled Small Batches):**
   - 1 historical replay batch (`3–5` events) → verify `soar_provenance` survives Wazuh Manager → Indexer → Poller → `alerts` with `run_id`, `mode='historical_replay'`, original `2020/2021` `systemTime` intact.
   - 1 synthetic simulation run (`2–4` events) → verify `mode='synthetic_simulation'`, `synthetic='true'`, real Wazuh rule fires, `alerts` linked to `run_id`.
   - Closed-loop test on a temporary DB copy (or dedicated labeled test incident): Run → Alert → Correlation Suggestion → Incident → Note/Finding → Response Request → Peer Approval → Execute → Simulated Asset State Changed → Timeline & Audit show full chain.
3. **Frontend Tests (Vitest + Production Build):**
   - Mocked tests covering Attack Lab modes, provenance badges, cross-links (`Run ↔ Alert ↔ Incident ↔ Asset`), Response approval/SoD UI, failure/partial states, and all existing 33 Phase 5A–5D tests.
4. **Full 7,960-Event Evaluation (Phase E7 Only, Explicit Approval Required):**
   - Measure ingestion rate, Indexer lag, SQLite query timing, alert volumes by rule ID, correlation clustering behavior, and document honestly without claiming precision/recall lacking complete ground-truth labels.

---

## J. Risks & Honest Limitations

1. **Synthetic telemetry ≠ real Windows kernel Sysmon events:** Generated JSON mimics Sysmon fields to test SIEM/SOAR detection and workflow pipelines; it does not exercise Windows ETW, Sysmon driver behavior, or real attacker tradecraft.
2. **Simulated asset state ≠ real endpoint containment:** Updating `simulated_assets.status = 'isolated'` demonstrates SOAR orchestration and state tracking only; no actual OS host, account, process, file, or firewall is modified.
3. **Shared `X-API-Key` identity limit remains:** Both Attack Lab actions and SOC Console approvals authenticate the API *client* (`api_key_client`), so separation of duties (`approver != requested_by`) remains simulated governance rather than cryptographic RBAC.
4. **No git repository initialized yet:** Currently relies exclusively on manual timestamped backups in `backups/`. Initializing a local `.git` repository (with `.env`, `data/`, `backups/`, `node_modules/` gitignored) is strongly recommended before Phase E1 edits.
5. **SQLite concurrency ceiling:** Single-writer WAL mode with `busy_timeout=5000` easily handles academic replay speeds and local users, but high-concurrency multi-process throughput would eventually require PostgreSQL (not needed today).
6. **Non-Sysmon `attack_data` files:** Only `windows-sysmon.log`, `windows-sysmon_creddump.log`, and `createdump_windows-sysmon.log` match the current XML Sysmon parser and custom rules. `windows-security.log`, `windows-powershell.log`, `windows-system.log`, and `crowdstrike_falcon.log` should be shown as *"unsupported format"* rather than silently mis-parsed.
7. **Wazuh JSON decoder scalar stringification:** Booleans and integers inside `data.soar_provenance` arrive as strings in OpenSearch alerts — handled by storing/parsing provenance fields as strings.
8. **Missing `.env` on disk:** `C:\Projects\wazuh-soar\.env` must be created from `.env.example` before running live backend/frontend integration manually.
9. **Cross-run correlation ambiguity:** Running two scenarios on the same simulated hostname inside the same time window could cause `correlation.py` to suggest grouping them together unless the analyst checks `run_id` / `source_mode` (or each synthetic run uses a distinct default simulated host suffix!). Giving each synthetic scenario run a distinct default simulated host (e.g., `sim-win-<short-run-id>.lab.local`) cleanly prevents accidental cross-run blending!

---

## Stop Condition & Decisions Needed Before Phase E1

**No code, database schema, Wazuh configuration, Docker setting, dataset, or frontend file was modified during this audit.**

Please review and confirm:
1. **Approve the revised roadmap (Phases E1–E7)** and whether to start with **Phase E1** next.
2. **Telemetry delivery option:** Confirm **Option A** (single locked writer to existing `ingest/sysmon_replay.jsonl`, zero `ossec.conf` change) vs **Option B** (separate `ingest/sysmon_synthetic.jsonl` + second `<localfile>` block in `ossec.conf`).
3. **Default synthetic hostname strategy:** Confirm using unique per-run hostnames (e.g., `sim-win-<run_suffix>.lab.local`) to avoid accidental cross-run correlation.
4. **Optional hygiene:** Would you like to initialize local `git` version control (respecting `.gitignore`) before Phase E1 edits?
