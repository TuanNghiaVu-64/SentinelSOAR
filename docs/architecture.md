# System Architecture — Wazuh-Based SOAR & Attack Lab

## 1. High-Level Architecture

The platform pairs **Wazuh 4.14.9** (real SIEM detection & indexing) with a custom Python/FastAPI SOAR backend, SQLite WAL persistence, and a React + TypeScript frontend divided into two integrated workspaces: **Attack Lab** and **SOC Console**.

```mermaid
flowchart TD
    subgraph UI["Frontend (React 19 + TypeScript + Vite)"]
        AL["Attack Lab (/lab/*)"]
        SOC["SOC Console (/, /alerts, /incidents, /investigations, /response, /assets)"]
    end

    subgraph API["FastAPI Backend (src/wazuh_soar/api/, v0.7.0-e4)"]
        AUTH["X-API-Key Guard"]
        REP["ReplayService (Historical XML)"]
        SIM["SimulationService (Synthetic JSON)"]
        DEL["TelemetryDeliveryService (Thread + OS File Lock)"]
        POLL["AlertPoller (Strict TLS + search_after)"]
        CORE["Alerts, Incidents, Correlation, Investigation"]
        RESP["ResponseRepository (Approval + SoD + BEGIN IMMEDIATE)"]
        AST["AssetRepository (Simulated Inventory)"]
    end

    subgraph DATA["Local Storage"]
        DS["Read-Only Splunk attack_data (T1003.001)"]
        DB[("SQLite data/soar.db (Schema v6, WAL, 8 triggers)")]
        ING["ingest/sysmon_replay.jsonl"]
    end

    subgraph WZ["Real Wazuh 4.14.9 Pipeline"]
        AG["Windows Agent: GooningMachine (001)"]
        MG["Wazuh Manager (Rules 100100–100142)"]
        IX["Wazuh Indexer (wazuh-alerts-4.x-*)"]
    end

    AL --> AUTH
    SOC --> AUTH
    AUTH --> REP & SIM & CORE & RESP & AST
    DS --> REP
    REP & SIM --> DEL --> ING --> AG --> MG --> IX
    IX -->|"Strict TLS"| POLL --> DB
    REP & SIM & CORE & RESP & AST --> DB
```

**Core Invariant:** Neither Historical Replay nor Synthetic Simulation ever inserts directly into `alerts`. Every alert stored in `soar.db` originates from real Wazuh Manager rule evaluation and Wazuh Indexer retrieval.

## 2. Backend Module Layout (`src/wazuh_soar/`)

| Package | Responsibility |
|---|---|
| `src/wazuh_soar/` | Phase 1 safe streaming Sysmon XML parser (`parser.py`), nanosecond timestamp sorter & Wazuh JSON mapper (`normalizer.py`), validator, and staging replay utilities |
| `src/wazuh_soar/telemetry/` | Provenance envelopes & fingerprinting (`provenance.py`), cross-process locked Option A JSONL writer with `fsync` & rollback (`delivery.py`), read-only T1003.001 dataset discovery (`datasets.py`) |
| `src/wazuh_soar/simulation/` | Static catalog of 4 synthetic T1003.001/T1055 scenarios (`scenarios.py`) and pure-Python deterministic Sysmon-shaped JSON generator (`generator.py`) — zero OS/subprocess execution |
| `src/wazuh_soar/integration/` | Strict-TLS HTTPS Wazuh Indexer client, alert-only query guard, normalization (incl. EID 1 `image`, EID 11 `targetFilename`, provenance extraction), SQLite `AlertStore` (`PRAGMA busy_timeout=5000`), and overlapping `search_after` `AlertPoller` |
| `src/wazuh_soar/api/` | FastAPI app factory, `X-API-Key` auth, additive migrations v1–v6 (`database.py`), repositories, explainable correlation engine (`correlation.py`), static 6-action response catalog & local simulation engine, replay/simulation coordinators, and 7 route modules under `routes/` |

## 3. Database Schema (SQLite WAL, Version `6`)

All migrations (`1`–`6` in [database.py](../src/wazuh_soar/api/database.py)) are additive and idempotent:

- **Phase 3:** `alerts` (native `_index::_id` PK + untouched `raw_json` + nullable E1 provenance columns: `run_id`, `source_mode`, `source_ref_id`, `event_fingerprint`), `poll_checkpoints`
- **Migration 1 (4A):** `alert_status_history`
- **Migration 2 (4B):** `incidents`, `incident_alerts` (M:N link table; unlink preserves original alerts)
- **Migration 3 (4C):** `incident_notes`, `incident_note_history`, `incident_findings`, `incident_audit_log` *(append-only triggers)*
- **Migration 4 (4D):** `response_actions`, `response_action_history` *(append-only triggers)*, `response_approvals` *(append-only triggers)*
- **Migration 5 (E1):** `simulation_runs`, `generated_telemetry` (`UNIQUE(run_id, event_seq)`)
- **Migration 6 (E4):** `simulated_assets` (`CHECK (is_simulated = 1)`, `UNIQUE(asset_type, asset_key, scope_key)`), `simulated_asset_events` *(append-only triggers)*, plus nullable `response_actions.target_asset_id` & `response_actions.run_id`

Total append-only SQLite triggers: **8** (`BEFORE UPDATE` and `BEFORE DELETE` on `incident_audit_log`, `response_action_history`, `response_approvals`, and `simulated_asset_events`).

## 4. Provenance & Identity Separation

- **`run_id`** (`RUN-YYYYMMDD-XXXXXXXX`): unique replay/simulation execution instance.
- **`source_mode`**: `historical_replay` | `synthetic_simulation` (legacy `soar_replay` maps to `historical_replay` with `run_id = NULL`; pre-existing unattributed alerts stay `NULL`).
- **`source_ref_id`**: allowlisted dataset ID or static scenario ID.
- **`event_fingerprint`**: SHA-256 of canonical `win` payload (never replaces Wazuh Indexer `_index::_id` `alert_identity`).
- **Host vs Agent:** `data.win.system.computer` holds the historical host (e.g., `win-dc-137.attackrange.local`) or per-run simulated host (`sim-win-<suffix>.lab.local`), while `agent.name` is always the collecting Windows agent (`GooningMachine`, ID `001`).
- **Timestamps:** Original Sysmon `event_timestamp` (`systemTime`), `ingestion_timestamp`, and Wazuh Indexer `indexed_timestamp` (`@timestamp`) are stored and displayed separately.
- **Actor Attribution:** `X-API-Key` authenticates the API client (`api_key_client`), stored alongside claimed analyst names (`requested_by`, `approver`, etc.).

## 5. Custom Wazuh Detection Rules (`100100–100142`)

Deployed at `/var/ossec/etc/rules/local_sysmon_replay_rules.xml` (mirrored in [phase3_6_rules_candidate.xml](../wazuh/rules/phase3_6_rules_candidate.xml)):
- Match JSON-decoded `win.system.channel == "Microsoft-Windows-Sysmon/Operational"` and `win.system.providerName == "Microsoft-Windows-Sysmon"`.
- Cover **EID 10** (`100112–100119`), **EID 8** (`100122`), **EID 1** (`100132–100135`), and **EID 11** (`100142`).
- Separate routine OS/CSRSS/wininit LSASS access (L3) from analyst review (L7–L8) and high-severity credential dumping/injection (L10–L12, MITRE `T1003.001`, `T1055`).

## 6. REST API Surface (`/api/v1/*`)

| Domain | Endpoints | Auth |
|---|---|---|
| **Health** | `GET /health` | Public |
| **Alerts** | `GET /alerts`, `GET /alerts/{id}`, `PATCH /alerts/{id}`, `POST /alerts/sync` | `X-API-Key` |
| **Incidents & Correlation** | `GET/POST /incidents`, `GET/PATCH /incidents/{id}`, `POST /incidents/{id}/alerts`, `DELETE /incidents/{id}/alerts/{alert_id}`, `POST /incidents/correlations/suggest` | `X-API-Key` |
| **Investigation** | `GET/POST /incidents/{id}/notes`, `GET/PATCH/DELETE /incidents/{id}/notes/{note_id}`, `GET/POST /incidents/{id}/findings`, `PATCH /incidents/{id}/findings/{finding_id}`, `GET /incidents/{id}/timeline`, `GET /incidents/{id}/evidence`, `GET /incidents/{id}/audit` | `X-API-Key` |
| **Response** | `GET /response/actions`, `GET/POST /response/requests`, `GET /response/requests/{id}`, `POST /response/requests/{id}/{approve,reject,cancel,execute}` | `X-API-Key` |
| **Simulated Assets** | `GET/POST /assets`, `GET /assets/{asset_id}` | `X-API-Key` |
| **Attack Lab** | `GET /lab/datasets`, `GET /lab/datasets/{id}`, `POST /lab/replays`, `GET /lab/scenarios`, `GET /lab/scenarios/{id}`, `POST /lab/simulations`, `GET /lab/runs`, `GET /lab/runs/{id}`, `POST /lab/runs/{id}/stop`, `GET /lab/runs/{id}/{telemetry,alerts}` | `X-API-Key` |
