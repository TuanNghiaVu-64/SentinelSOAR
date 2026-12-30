# Phase 5B Implementation Report — Alert Management UI

**Date:** 2026-12-30  
**Project:** `C:\Projects\wazuh-soar`  
**Frontend Location:** `C:\Projects\wazuh-soar\frontend\`  
**Stack:** React 19, TypeScript 5.8, Vite 6.4, React Router 7.5, native Fetch API, Vitest 3.2 + React Testing Library  
**Status:** **COMPLETE — STOPPED for review (Phase 5C Incidents UI not started)**

---

## 1. Pre-Implementation Inspection Summary

Inspected the existing Phase 5A frontend (`frontend/src/api/*`, `ApiKeyContext`, `AppLayout`, `AppRoutes`) and verified the exact FastAPI backend alert contract (`routes/alerts.py`, `alert_service.py`, `alert_repository.py`, `schemas.py`, `auth.py`):

- **`GET /api/v1/alerts`** (`X-API-Key` required):
  - Pagination: `limit` (`1..500`, default `50`), `offset` (`>= 0`, default `0`).
  - Server-side filters: `min_level`, `max_level`, `rule_id`, `rule_group`, `agent_name`, `source_computer`, `status`, `mitre_id`, `event_from`, `event_to`, `indexed_from`, `indexed_to`.
  - Returns `{ items: AlertSummary[], total, limit, offset }`.
- **`GET /api/v1/alerts/{alert_id}`** (`X-API-Key` required):
  - Returns `AlertDetail` (`AlertSummary` + untouched `raw_alert` + `status_history`).
- **`PATCH /api/v1/alerts/{alert_id}`** (`X-API-Key` required):
  - Body (`extra="forbid"`): `status` (`new|acknowledged|investigating|closed`), `analyst` (`1..100`), optional `reason` (`<= 500`).
  - Returns updated `AlertDetail` without modifying `raw_alert`.
- **Zero backend changes required.** Phase 5A's centralized `apiRequest<T>` client and in-memory `ApiKeyContext` were reused directly (no second API client).

---

## 2. Updated Frontend Directory Structure & Files

```text
frontend/src/
├── api/
│   ├── client.ts                     # Reused Phase 5A centralized Fetch wrapper
│   ├── health.ts                     # Reused Phase 5A health check module
│   ├── alerts.ts                     # NEW: buildAlertsQueryString, fetchAlerts, fetchAlertDetail, updateAlertStatus, format/tone/eventdata helpers
│   └── types.ts                      # MODIFIED: added AlertStatus, AlertSummary, AlertDetail, AlertListResponse, AlertFilters, AlertStatusUpdatePayload
├── components/
│   ├── ApiKeyPanel.tsx               # Reused
│   ├── StatusBadge.tsx               # Reused
│   └── alerts/
│       ├── SeverityBadge.tsx         # NEW: Wazuh technical rule level (0–16), distinct from status
│       ├── AlertFiltersBar.tsx       # NEW: server-side filters (Apply/Clear, active chips, min>max check)
│       ├── AlertTable.tsx            # NEW: compact table separating host/agent & original/indexed timestamps
│       ├── RawEvidencePanel.tsx      # NEW: collapsible formatted raw Wazuh JSON viewer + copy-to-clipboard
│       └── AlertStatusForm.tsx       # NEW: status selector, analyst attribution, reason, confirmation step, anti-double-submit
├── layouts/AppLayout.tsx             # MODIFIED: removed "5B" badge on Alerts nav link; updated subtitle
├── pages/
│   ├── OverviewPage.tsx              # Reused (Phase 5A intact)
│   ├── PlaceholderPage.tsx           # Reused (5C–5E placeholders intact)
│   ├── AlertsPage.tsx                # NEW: /alerts dashboard with server-side pagination & filtering
│   └── AlertDetailPage.tsx           # NEW: /alerts/:alertId detail, timestamps, process info, workflow & raw JSON
├── routes/AppRoutes.tsx              # MODIFIED: wired /alerts and /alerts/:alertId
├── styles/alerts.css                 # NEW: dark SOC table, filter bar, detail grid & evidence styles
├── main.tsx                          # MODIFIED: imported alerts.css
└── tests/
    ├── apiClient.test.ts             # Reused (7 tests)
    ├── app.test.tsx                  # MODIFIED: updated nav placeholder check for 5C–5E (5 tests)
    └── alerts.test.tsx               # NEW: 9 comprehensive Phase 5B tests
```

Additional read-only backend verification script: [verify_phase5b_live.py](file:///C:/Projects/wazuh-soar/scripts/verify_phase5b_live.py).  
**Zero backend source files or database schemas were modified.**

---

## 3. Data Semantics & Scale Readiness Notes

1. **Original Event Time vs Wazuh Indexed Time:** Always rendered in separate table columns and separate detail rows (`formatUtcTimestamp()`), with raw ISO strings preserved in tooltips and `Original Raw String`. Historical Sysmon times (`2021-02-03`) are never labeled as indexed times (`2026-12-29`).
2. **Source Host vs Collecting Agent:** Always displayed separately (`source_computer`, e.g. `win-dc-262.attackrange.local`, vs `agent_name`, e.g. `GooningMachine (ID 001)`).
3. **Rule Level vs Alert Status:** Rendered with distinct labels (`SeverityBadge` → `Level 12` vs `StatusBadge` → `new`). Alerts are framed neutrally as detections requiring investigation, not automatically confirmed compromises.
4. **Missing Fields:** Every absent optional field displays `—` (never invented). `User Account` reads strictly from `raw_alert.data.win.eventdata.user`, ignoring Sysmon's `S-1-5-18` service SID (while preserving `security.userID` untouched inside **Raw Wazuh Evidence**).
5. **Scale Considerations (Important before Phase 6 full 7,960-event replay):**
   - Pagination (`limit`/`offset`) and all 12 filters execute **strictly server-side** against SQLite (`GET /api/v1/alerts`) — the browser never fetches all alerts to paginate locally.
   - Filters require clicking **Apply Filters** (prevents request storms while typing) and reset `offset` to `0`.
   - Raw JSON evidence is **collapsed by default** and rendered in a bounded scrollable container so large payloads do not break page layout.
   - Future scale improvement to consider in Phase 6: add SQLite indexes on `rule_id`, `event_id`, and JSON-backed `mitre_ids`/`rule_groups` (or summary counts from a dedicated backend aggregate endpoint) if query latency grows on tens of thousands of alerts.
   - Note: `Summary Strip` shows only real API query metadata (`Matching Alerts` = `total`, `Showing Range`, `Page`) — no fabricated per-severity counts computed from a single page.

---

## 4. Verification Results (Mocked Tests vs Build vs Live Backend)

### A. Automated Frontend Tests (Mocked `fetch` — Vitest + React Testing Library)
Command: `npm test` in `C:\Projects\wazuh-soar\frontend`  
Result: **`Test Files 3 passed (3) | Tests 21 passed (21)`**
- Phase 5A tests intact: [apiClient.test.ts](file:///C:/Projects/wazuh-soar/frontend/src/tests/apiClient.test.ts) (7/7), [app.test.tsx](file:///C:/Projects/wazuh-soar/frontend/src/tests/app.test.tsx) (5/5).
- Phase 5B tests in [alerts.test.tsx](file:///C:/Projects/wazuh-soar/frontend/src/tests/alerts.test.tsx) (9/9):
  - Clean query-string builder omitting empty params
  - Loading state → rendered alert rows with distinct host/agent & timestamps
  - Empty state on `total: 0`
  - Error banner on HTTP `401`
  - Server-side pagination (`Next` → `offset=25`) + filter reset (`offset=0`, `rule_id=100117`)
  - Alert detail: separate timestamps, host vs agent, `User Account` shows `—` (ignoring `S-1-5-18`), expanded untouched raw JSON preserves `userID: "S-1-5-18"`, Copy JSON verified via clipboard spy
  - Status update: missing analyst blocked, confirmation step required, exact `PATCH` payload sent, refreshed status & status history displayed
  - Failed `PATCH` (`409`) does NOT falsely update displayed status
  - Double-click while `PATCH` is in flight prevented (button disabled, 1 `PATCH` sent)

### B. TypeScript & Production Build
Command: `npm run build` (`tsc -b && vite build`)  
Result: **PASS (`575ms`, 0 errors, 0 warnings)**
- `dist/index.html` (`0.42 kB`), `dist/assets/index-CVhj_QcT.css` (`12.14 kB`), `dist/assets/index-CbbZaAOj.js` (`306.76 kB`).

### C. Real Local FastAPI Backend Integration (`scripts/verify_phase5b_live.py`)
1. **Read-only checks against REAL `data/soar.db` (`Origin: http://127.0.0.1:5173`):**
   - `GET /api/v1/alerts?limit=5&offset=0`: HTTP `200`, `total: 17`, `count: 5`
   - `GET /api/v1/alerts?limit=5&offset=5`: HTTP `200`, `count: 5`, distinct pages (`true`)
   - `GET /api/v1/alerts?min_level=12&mitre_id=T1003.001&agent_name=GooningMachine`: HTTP `200`, `total: 8`
   - `GET /api/v1/alerts?rule_id=999999`: HTTP `200`, `total: 0`
   - `GET /api/v1/alerts?min_level=12&max_level=3`: HTTP `422`
   - `GET /api/v1/alerts/{id}`: HTTP `200` (`source_computer: "win-dc-262.attackrange.local"`, `agent_name: "GooningMachine"`, `event_timestamp: "2021-02-03T21:34:49.786484900Z"`, `indexed_timestamp: "2026-12-29T18:54:32.116Z"`)
   - `GET /api/v1/alerts/wazuh::DOES_NOT_EXIST`: HTTP `404`
   - **`real_db_unchanged: true`** (SHA-256 identical before and after; zero live alert statuses altered)
2. **Write check (`PATCH`) strictly on an isolated temporary COPY of `data/soar.db`:**
   - `PATCH` returned HTTP `200`, `new_status: "investigating"`, `history_count: 1`, **`raw_alert_unchanged: true`**.

### D. Screenshots
No interactive browser screenshots were captured in this headless session; all UI states, interactions, and live API contracts were verified programmatically.

---

## 5. Known Limitations & Notes

1. **Simulated analyst identity:** `X-API-Key` authenticates the API *client* only; the `Analyst (Claimed Attribution)` field in `AlertStatusForm` is simulated attribution recorded in backend status history.
2. **Backend `.env` still absent on disk:** Needed only when running `python -m wazuh_soar.api` manually (Phase 5A Overview flags Indexer as `unconfigured` until created).
3. **Current dataset volume is 17 alerts:** Full 7,960-event replay (Phase 6) will exercise multi-page performance and `json_each` filtering under realistic load.
4. **No URL-synced filter state yet:** Applied filters and page offset live in React state (reset when reloading the page); straightforward enhancement later if desired.

---

## 6. Next Step

Phase 5B is complete and verified. **Stopped here awaiting your explicit approval before starting Phase 5C (Incidents & Explainable Correlation UI).**
