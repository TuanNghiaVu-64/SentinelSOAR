# Evaluation Report — End-to-End & Full 7,960-Event T1003.001 Dataset

Raw machine-readable output: [phase_e7_evaluation_summary.json](phase_e7_evaluation_summary.json)  
Reproducible script: [run_phase_e7_evaluation.py](../scripts/run_phase_e7_evaluation.py)

## 1. Methodology

Both evaluations ran against the **real Wazuh 4.14.9 pipeline** (`ingest/sysmon_replay.jsonl` → Windows Agent `GooningMachine` → Wazuh Manager rules `100100–100142` → Wazuh Indexer → strict-TLS `AlertPoller`) while writing SOAR state into an isolated temporary copy of `data/soar.db` so the live baseline DB stayed intact.

## 2. Offline Rule Validation (`wazuh-logtest` v4.14.9)

- **All 4 synthetic scenarios (10 total events):** **`10/10` exact rule ID, severity level, and `soar_provenance` matches** (`100132` L12, `100115` L12, `100142` L10, `100117` L12, `100122` L12, `100119` L8) with zero Wazuh rule modifications.

## 3. Closed-Loop Synthetic Workflow (`syn_taskmgr_lsass_dump`)

| Metric | Result |
|---|---|
| Run ID / Simulated Host | `RUN-20261229-BC8356FC` / `sim-win-bc8356fc.lab.local` |
| Events Delivered → Alerts Indexed | `2 / 2` → **`2` real alerts** in `15.2 s` (`100117` L12, `100142` L10) |
| Correlation Suggestions | `1` group combining both alerts |
| Incident Created (Manual) | `INC-20261229-DF7A0DEB` (+ Note + Finding) |
| Self-Approval Check | Blocked (**HTTP `409 Conflict`**) |
| Peer Approval & Execution | `RESP-20261229-BFD2A486` (`completed`, `real_endpoint_modified: false`) |
| Simulated Host Transition | `active → isolated` (`2` append-only events) |
| Unified Timeline Categories | `security_event: 2`, `analyst_action: 5`, `response_action: 4` |

## 4. Full 7,960-Event Historical T1003.001 Replay (`windows-sysmon.log`)

- **Run ID:** `RUN-20261229-4FDD49CD`
- **Delivery:** **`7,960 / 7,960`** events delivered (`0` skipped duplicates, **`0` failed**) in **`94.12 s`** (**`84.6 events/sec`** under thread lock + Windows `msvcrt.locking` + `os.fsync()`)
- **Indexer Stabilization:** **`81.08 s`** → **`223` real Wazuh alerts linked to `RUN-20261229-4FDD49CD`** (**`97.2%` noise reduction**)

### Alert Event ID Distribution (Zero Loss Confirmed)

| Event ID | Meaning | Alerts Indexed | Source Dataset Match |
|---|---|---:|---|
| `10` | ProcessAccess targeting `lsass.exe` | **`163`** | 100% of all 163 LSASS-targeting EID 10 events |
| `8` | CreateRemoteThread targeting `lsass.exe` | **`37`** | 100% of all 37 EID 8 events |
| `1` | ProcessCreate credential-dumping activity | **`17`** | Matched rules `100132`, `100133`, `100135` |
| `11` | FileCreate LSASS/Dumpert `.dmp` artifacts | **`6`** | Matched rule `100142` |
| **Total** | | **`223`** | |

### Rule ID & Severity Breakdown

| Rule ID (Level) | Count | Rule ID (Level) | Count |
|---|---:|---|---:|
| `100115` (L12) | `51` | `100119` (L8) | `1` |
| `100122` (L12) | `37` | `100114` (L7) | `2` |
| `100132` (L12) | `12` | `100113` (L3) | `103` |
| `100117` (L12) | `1` | `100112` (L3) | `3` |
| `100142` (L10) | `6` | `100118` (L3) | `1` |
| `100133` (L10) | `2` | `100116` (L3) | `1` |
| `100135` (L8) | `3` | | |

### Backend & SQLite Performance (`248` alerts in temp WAL DB)

- `GET /api/v1/alerts?limit=50`: **`12.41 ms`**
- `GET /api/v1/alerts?run_id=...&min_level=7`: **`10.11 ms`**
- `POST /api/v1/incidents/correlations/suggest` (`134` high-severity alerts → `6` suggestions): **`95.81 ms`**

### Integrity Verification

- `data/soar.db` unchanged: `SHA-256: 8EA3F916897A66680F673D52D140B3A9AC050103396CCBF3EE3F2DFCA471D8B8` (`17` baseline alerts with `NULL` provenance)
- `windows-sysmon.log` unchanged: `SHA-256: a1905850598f1e943708c3329190e29c6cb046389c1575cb2afd6369b5f269f1`

## 5. Earlier Phase Evidence

Archived raw JSON/CSV snapshots from Phases 1–3.6A are preserved in [archive/evidence/](archive/evidence/) and phase-by-phase reports in [archive/historical_phase_reports/](archive/historical_phase_reports/).
