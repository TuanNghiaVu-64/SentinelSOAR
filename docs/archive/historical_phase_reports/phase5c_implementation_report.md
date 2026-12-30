# Phase 5C Implementation Report — Incident Management & Explainable Correlation UI

**Date:** 2026-12-30  
**Project:** `C:\Projects\wazuh-soar`  
**Frontend Location:** `C:\Projects\wazuh-soar\frontend\`  
**Stack:** React 19, TypeScript 5.8, Vite 6.4, React Router 7.5, native Fetch API, Vitest 3.2 + React Testing Library  
**Status:** **COMPLETE — STOPPED for review (Phase 5D Investigations UI not started)**

---

## 1. Architecture & Implementation Summary

Phase 5C replaces the `/incidents` placeholder with a complete **Incident Management & Explainable Correlation UI**, reusing Phase 5A's centralized `apiRequest<T>` client, in-memory `ApiKeyContext`, dark SOC layout, and Phase 5B's alert detail links and `SeverityBadge`/`StatusBadge` components.

**Zero backend source files, database schemas, Wazuh rules, or live database records were modified.**

---

## 2. Files Created & Modified

| File | Action | Purpose |
|---|---|---|
| [types.ts](file:///C:/Projects/wazuh-soar/frontend/src/api/types.ts) | Modified | Added exact Phase 4B incident & correlation TypeScript contracts |
| [incidents.ts](file:///C:/Projects/wazuh-soar/frontend/src/api/incidents.ts) | Created | API functions for all 7 endpoints + tones, criterion labels, `getPeakPairScore()` |
| [incidents.css](file:///C:/Projects/wazuh-soar/frontend/src/styles/incidents.css) | Created | Dark SOC styles for tabs, lifecycle bar, correlation cards, pairwise evidence, promotion confirmation |
| [IncidentBadges.tsx](file:///C:/Projects/wazuh-soar/frontend/src/components/incidents/IncidentBadges.tsx) | Created | Separate `Severity` vs `Priority` vs `Status` badges + lifecycle stepper |
| [IncidentCreateForm.tsx](file:///C:/Projects/wazuh-soar/frontend/src/components/incidents/IncidentCreateForm.tsx) | Created | Validated manual incident creation form with exact backend enums |
| [CorrelationWorkspace.tsx](file:///C:/Projects/wazuh-soar/frontend/src/components/incidents/CorrelationWorkspace.tsx) | Created | Read-only suggestion runner, expandable pairwise evidence & raw JSON, safe manual promotion flow |
| [IncidentsPage.tsx](file:///C:/Projects/wazuh-soar/frontend/src/pages/IncidentsPage.tsx) | Created | `/incidents` tabs (Incidents List w/ filters & pagination; Correlation Suggestions) |
| [IncidentDetailPage.tsx](file:///C:/Projects/wazuh-soar/frontend/src/pages/IncidentDetailPage.tsx) | Created | `/incidents/:incidentId` metadata, workflow updates, alert link/unlink w/ preservation notice |
| [AppRoutes.tsx](file:///C:/Projects/wazuh-soar/frontend/src/routes/AppRoutes.tsx) | Modified | Wired `/incidents` and `/incidents/:incidentId` |
| [AppLayout.tsx](file:///C:/Projects/wazuh-soar/frontend/src/layouts/AppLayout.tsx) | Modified | Removed `5C` tag; updated subtitle |
| [main.tsx](file:///C:/Projects/wazuh-soar/frontend/src/main.tsx) | Modified | Imported `incidents.css` |
| [incidents.test.tsx](file:///C:/Projects/wazuh-soar/frontend/src/tests/incidents.test.tsx) | Created | 7 automated Phase 5C tests (mocked `fetch`) |
| [app.test.tsx](file:///C:/Projects/wazuh-soar/frontend/src/tests/app.test.tsx) | Modified | Updated placeholder route check (5D & 5E remain placeholders) |
| [verify_phase5c_live.py](file:///C:/Projects/wazuh-soar/scripts/verify_phase5c_live.py) | Created | Read-only real-DB + temp-DB full workflow check |
| [frontend/README.md](file:///C:/Projects/wazuh-soar/frontend/README.md) & [README.md](file:///C:/Projects/wazuh-soar/README.md) | Modified | Documented Phase 5C routes & status |

---

## 3. Actual Backend API Contracts Used

Verified directly against [routes/incidents.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/routes/incidents.py) and [incident_schemas.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/incident_schemas.py):

| Method | Path | Frontend Function | Notes |
|---|---|---|---|
| `GET` | `/api/v1/incidents` | `fetchIncidents` | Server-side `limit`, `offset`, `status`, `severity`, `priority`, `classification`, `assigned_to` |
| `POST` | `/api/v1/incidents` | `createIncident` | Exact enums; returns `201 IncidentDetail` |
| `GET` | `/api/v1/incidents/{incident_id}` | `fetchIncidentDetail` | Returns `IncidentDetail` with linked `alerts[]` |
| `PATCH` | `/api/v1/incidents/{incident_id}` | `updateIncident` | Sends `updated_by` (claimed attribution) |
| `POST` | `/api/v1/incidents/{incident_id}/alerts` | `linkAlertsToIncident` | Sends `alert_ids`, `added_by`, `reason`, optional `correlation_rule` |
| `DELETE` | `/api/v1/incidents/{incident_id}/alerts/{alert_id}` | `unlinkAlertFromIncident` | Sends `removed_by`, optional `reason` query params; preserves original alert |
| `POST` | `/api/v1/incidents/correlations/suggest` | `suggestCorrelations` | `time_window_seconds` (`1..86400`), `min_score` (`1..20`), `include_low_severity` (`bool`) |

**Important verified schema nuance:** `CorrelationSuggestion` does **not** expose a single top-level `score` field; scores live per pair inside `pair_evidence[].score`. The UI displays **Peak Pair Score** (`Math.max` of returned pairwise scores) labeled explicitly as `(rule weight sum, not probability)`.

---

## 4. Incident Management & Lifecycle

- **List page (`/incidents`):** Displays Incident ID, Title, Severity, Priority, Status, Classification, Assigned Analyst, Linked Alert count, Created/Updated UTC timestamps; server-side filters (`status`, `severity`, `priority`, `classification`, `assigned_to`) and pagination (`10/25/50/100`).
- **Create form:** Validates required `title` and `created_by` (claimed attribution); supports exact backend enums for `severity`, `priority`, `classification`, optional `description`, and `assigned_to`. Navigates directly to the new incident detail page upon creation.
- **Detail page (`/incidents/:incidentId`):**
  - Displays lifecycle stepper `new → investigating → contained → resolved → closed` with an explicit note that **contained** is an analyst workflow state, **not** actual endpoint isolation.
  - Allows updating `status`, `severity`, `priority`, `classification`, and `assigned_to` with required `updated_by`.
  - **Linked alerts:** Links to Phase 5B `/alerts/:alertId` detail views; supports linking existing alerts by ID (`added_by` + `reason`) and unlinking with an inline confirmation explicitly stating that the original alert remains preserved.

---

## 5. Explainable Correlation & Manual Incident Creation Workflow

- **Correlation tab:** Calls `POST /api/v1/incidents/correlations/suggest` on explicit button click (never on mount, never auto-creates incidents).
- **Suggestion cards:** Display `suggestion_id`, original `source_computer`, alert count, **Peak Pair Score** (not probability), combined MITRE techniques, original event time span, explanation text, readable matched criteria chips, expandable **Pairwise Evidence** (clickable `/alerts/:id` links, pair score, `Δt`, per-criterion weights and details), and expandable raw JSON.
- **Safe manual promotion flow:**
  1. Analyst clicks **Create Incident from Suggestion** (creates nothing).
  2. UI displays exact alert IDs to link and editable incident metadata + association reason.
  3. Analyst clicks **Review & Confirm** → final confirmation screen (still creates nothing).
  4. Only on **Confirm Create & Link Alerts**, frontend calls `POST /api/v1/incidents` with `alert_ids: []`, then links each selected alert via `POST /api/v1/incidents/{id}/alerts` carrying `correlation_rule: suggestion.suggestion_id`.
  5. If incident creation succeeds and one or more alert links fail, the UI clearly displays **Partial Alert Linking**, lists exact failed alert IDs and errors, and instructs the analyst **not** to re-create the incident (no silent retries).

---

## 6. Security & Data-Semantics Safeguards

- Uses existing `X-API-Key` held strictly in memory (never `localStorage`/`sessionStorage`/cookies).
- Distinguishes `source_computer` vs collecting `agent_name`, original event time vs indexed time, Wazuh rule level vs incident severity, and incident severity vs operational priority.
- Displays `—` for missing values; frames correlation suggestions neutrally as proposals requiring analyst review (scores are not probabilities).
- Clearly labels `created_by`, `updated_by`, `added_by`, and `removed_by` as claimed (simulated) analyst attribution.

---

## 7. Verification Results

### A. Automated Frontend Tests (Mocked `fetch` — Vitest + React Testing Library)
Command: `npm test` in `C:\Projects\wazuh-soar\frontend`  
Result: **`Test Files 4 passed (4) | Tests 28 passed (28)`** (`5.76s`)
- Phase 5A: `apiClient.test.ts` (`7/7`), `app.test.tsx` (`5/5`)
- Phase 5B: `alerts.test.tsx` (`9/9`)
- Phase 5C: [incidents.test.tsx](file:///C:/Projects/wazuh-soar/frontend/src/tests/incidents.test.tsx) (`7/7`):
  - Clean query string builder omitting empty params
  - Incident list rendering, filtering, and server-side pagination
  - Create-incident validation, creation, and navigation to detail
  - Incident updates, alert linking, and unlinking with preservation notice
  - Correlation parameter validation (`noValidate` inline error), pairwise evidence rendering, zero auto-created incidents
  - Selecting & cancelling creates nothing; explicit confirmation creates & links; **partial linking failure** accurately lists failed alert ID without re-creating incident
  - Empty correlation results state

### B. TypeScript & Production Build
Command: `npm run build` (`tsc -b && vite build`)  
Result: **PASS (`626ms`, 0 errors, 0 warnings)**
- `dist/index.html` (`0.42 kB`), `dist/assets/index-BIdiildI.css` (`15.52 kB`), `dist/assets/index-D_pIYnFd.js` (`348.71 kB`).

### C. Live FastAPI Backend Integration (`scripts/verify_phase5c_live.py`)
1. **Read-only checks against REAL `data/soar.db` (`Origin: http://127.0.0.1:5173`):**
   - `GET /api/v1/incidents`: HTTP `200`, `total: 0` before and after correlation (`list_total_after_corr: 0`).
   - `POST /api/v1/incidents/correlations/suggest` (`60s`, `min_score: 4`): HTTP `200`, `alerts_evaluated: 14`, `suggestions_count: 2` (`CORR-0F7335EBC7`, `CORR-D247A60C7B`).
   - **`real_db_unchanged: true`**.
2. **Mutating workflow strictly on an isolated temporary COPY:**
   - Create (`201`) → Link 3 alerts (`200`, `added_count: 3`) → Update to `investigating` (`200`) → Unlink (`200`, `alert_preserved: true`).

---

## 8. Known Limitations

1. **No cluster-level score field from backend:** Summarized honestly as **Peak Pair Score** computed from `pair_evidence[].score`.
2. **Linking from suggestion makes 1 `POST` per alert:** Chosen deliberately to preserve `correlation_rule` and report transparent per-alert partial completion; fine for typical cluster sizes (2–20 alerts), though a future bulk endpoint with per-item status would scale better if clusters reach hundreds of alerts.
3. **No alert picker dropdown when manually linking on Incident Detail:** Analysts paste an Alert Identity (copied from `/alerts`). Adding an inline search picker is a convenient future enhancement.
4. **Simulated identity only:** Single shared `X-API-Key` authenticates the API client, not individual human analysts.

---

## 9. Next Step

Phase 5C is complete and verified. **Stopped here awaiting your explicit approval before starting Phase 5D (Investigation Workspace UI).**
