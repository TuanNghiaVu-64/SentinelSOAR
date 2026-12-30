# Phase 5D Implementation Report — Investigation Workspace UI

**Date:** 2026-12-30  
**Project:** `C:\Projects\wazuh-soar`  
**Frontend Location:** `C:\Projects\wazuh-soar\frontend\`  
**Stack:** React 19, TypeScript 5.8, Vite 6.4, React Router 7.5, native Fetch API, Vitest 3.2 + React Testing Library  
**Status:** **COMPLETE — STOPPED for review (Phase 5E Response Orchestration UI not started)**

---

## 1. Architecture Summary

Phase 5D adds a dedicated **Investigation Workspace** (`/incidents/:incidentId/investigation`) and an incident selector index (`/investigations`) on top of Phases 5A–5C. It reuses the existing centralized `apiRequest<T>` client, in-memory `ApiKeyContext`, dark SOC layout, `IncidentBadges`, `SeverityBadge`, `StatusBadge`, and Phase 5B's `RawEvidencePanel`.

Tabs load **only** the data for the selected section (`Timeline`, `Evidence`, `Notes`, `Findings`, `Audit Log`) and wait for the incident header request to succeed before firing tab requests (avoiding wasted fetches on missing incidents).

**Zero backend source files, database schemas, Wazuh configurations, or live database records were modified.**

---

## 2. Files Created & Modified

| File | Action | Purpose |
|---|---|---|
| [types.ts](file:///C:/Projects/wazuh-soar/frontend/src/api/types.ts) | Modified | Added exact Phase 4C schemas (`Note*`, `Finding*`, `Timeline*`, `Evidence*`, `AuditLog*`) |
| [investigation.ts](file:///C:/Projects/wazuh-soar/frontend/src/api/investigation.ts) | Created | Client functions for all 11 Phase 4C endpoints + visual category/tone helpers |
| [investigation.css](file:///C:/Projects/wazuh-soar/frontend/src/styles/investigation.css) | Created | Distinct timeline borders, note/revision, finding card, and mini-JSON styles |
| [TimelinePanel.tsx](file:///C:/Projects/wazuh-soar/frontend/src/components/investigation/TimelinePanel.tsx) | Created | Chronological timeline w/ filters & timestamp/category separation |
| [EvidencePanel.tsx](file:///C:/Projects/wazuh-soar/frontend/src/components/investigation/EvidencePanel.tsx) | Created | Paginated evidence list, detail pane, reuses Phase 5B `RawEvidencePanel` |
| [NotesPanel.tsx](file:///C:/Projects/wazuh-soar/frontend/src/components/investigation/NotesPanel.tsx) | Created | Note CRUD, immutable original author, revision history, soft-delete w/ confirmation |
| [FindingsPanel.tsx](file:///C:/Projects/wazuh-soar/frontend/src/components/investigation/FindingsPanel.tsx) | Created | Structured findings w/ type & confidence filters, create & explicit edit |
| [AuditLogPanel.tsx](file:///C:/Projects/wazuh-soar/frontend/src/components/investigation/AuditLogPanel.tsx) | Created | Read-only append-only audit log (no edit/delete controls) |
| [InvestigationWorkspacePage.tsx](file:///C:/Projects/wazuh-soar/frontend/src/pages/InvestigationWorkspacePage.tsx) | Created | `/incidents/:incidentId/investigation` shell & tabs |
| [InvestigationsIndexPage.tsx](file:///C:/Projects/wazuh-soar/frontend/src/pages/InvestigationsIndexPage.tsx) | Created | `/investigations` incident selector linking into workspaces |
| [IncidentDetailPage.tsx](file:///C:/Projects/wazuh-soar/frontend/src/pages/IncidentDetailPage.tsx) | Modified | Added **Open Investigation Workspace** link |
| [AppRoutes.tsx](file:///C:/Projects/wazuh-soar/frontend/src/routes/AppRoutes.tsx) | Modified | Wired `/investigations` and `/incidents/:incidentId/investigation` |
| [AppLayout.tsx](file:///C:/Projects/wazuh-soar/frontend/src/layouts/AppLayout.tsx) | Modified | Removed `5D` tag; updated subtitle |
| [main.tsx](file:///C:/Projects/wazuh-soar/frontend/src/main.tsx) | Modified | Imported `investigation.css` |
| [investigation.test.tsx](file:///C:/Projects/wazuh-soar/frontend/src/tests/investigation.test.tsx) | Created | 5 comprehensive Phase 5D test suites (mocked `fetch`) |
| [app.test.tsx](file:///C:/Projects/wazuh-soar/frontend/src/tests/app.test.tsx) | Modified | Updated placeholder route check (only `5E` remains placeholder) |
| [verify_phase5d_live.py](file:///C:/Projects/wazuh-soar/scripts/verify_phase5d_live.py) | Created | Isolated temp-DB verification of all 11 backend endpoints |
| [frontend/README.md](file:///C:/Projects/wazuh-soar/frontend/README.md) & [README.md](file:///C:/Projects/wazuh-soar/README.md) | Modified | Documented Phase 5D routes & status |

---

## 3. Actual Backend API Contracts Used

Verified directly against [routes/investigation.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/routes/investigation.py) and [investigation_schemas.py](file:///C:/Projects/wazuh-soar/src/wazuh_soar/api/investigation_schemas.py) (prefix `/api/v1/incidents/{incident_id}`, all require `X-API-Key`):

| Method | Subpath | Frontend Function |
|---|---|---|
| `GET` | `/timeline` | `fetchIncidentTimeline` (`limit`, `offset`, `include_security_events`, `event_type`) |
| `GET` | `/evidence` | `fetchIncidentEvidence` (`limit`, `offset`) |
| `GET` | `/notes` | `fetchIncidentNotes` (`limit`, `offset`, `include_deleted`) |
| `POST` | `/notes` | `createIncidentNote` (`{ author, content }`) |
| `GET` | `/notes/{note_id}` | `fetchNoteDetail` (returns `NoteDetail` with `history[]`) |
| `PATCH` | `/notes/{note_id}` | `updateIncidentNote` (`{ editor, content }`; immutable `author`) |
| `DELETE` | `/notes/{note_id}` | `softDeleteIncidentNote` (`?deleted_by=...`; soft delete only) |
| `GET` | `/findings` | `fetchIncidentFindings` (`limit`, `offset`, `finding_type`, `confidence`) |
| `POST` | `/findings` | `createIncidentFinding` (`{ analyst, finding_type, title, description, confidence }`) |
| `PATCH` | `/findings/{finding_id}` | `updateIncidentFinding` (`{ updated_by, finding_type?, title?, description?, confidence? }`) |
| `GET` | `/audit` | `fetchIncidentAuditLog` (`limit`, `offset`, `action`) |

**Verified schema nuance:** `incident_note_history` stores `version`, `previous_content`, `new_content`, `edited_by`, `change_type`, and `changed_at` — it does **not** include a `change_reason` field. The UI reflects this accurately and never fabricates one.

---

## 4. Section Highlights & Data-Semantics Safeguards

- **Timeline:** Distinct visual left-borders and badges for **Security Telemetry** (`security_event`), **Incident Lifecycle**, **Alert Status Change** (`alert_status_changed`), **Analyst Action**, and **Response Action** (future Phase 5E). Security entries show **Original Event** time and **Wazuh Indexed** time separately (plus `Source Host` vs `Collecting Agent`); analyst entries show **Action Time** (`—` if missing).
- **Evidence Explorer:** Paginated table with row selection showing normalized host/agent/timestamps/process fields (`—` for missing values; ignores `S-1-5-18`), link to Phase 5B `/alerts/:alertId`, and reuses Phase 5B's `RawEvidencePanel` (collapsed by default, untouched JSON, Copy JSON).
- **Notes:** Immutable original author warning, edit preserves prior revisions, soft-delete requires explicit confirmation explaining the note is **not** physically erased, toggle to view soft-deleted notes and their retained history, and explicit note that undelete is unsupported by the backend.
- **Findings:** Explains **Finding Type** vs **Confidence** clearly; exact backend enums (`observation`, `hypothesis`, `confirmed_evidence`, `benign_explanation`, `conclusion` and `low`, `medium`, `high`); never auto-generates findings or treats them as automatic facts.
- **Audit Log:** Strictly read-only, append-only view of application/analyst actions with expandable `previous` / `next` JSON diffs and **zero** edit or delete controls.
- **Bug caught & fixed during testing:** `InvestigationWorkspacePage` originally mounted `<TimelinePanel />` before `fetchIncidentDetail` resolved, causing child `useEffect` to fire before the incident header check. Fixed by gating tab rendering on `incident` being loaded.

---

## 5. Verification Results

### A. Automated Frontend Tests (Mocked `fetch` — Vitest + React Testing Library)
Command: `npm test` in `C:\Projects\wazuh-soar\frontend`  
Result: **`Test Files 5 passed (5) | Tests 33 passed (33)`** (`6.38s`)
- Phases 5A–5C intact: `apiClient.test.ts` (`7/7`), `app.test.tsx` (`5/5`), `alerts.test.tsx` (`9/9`), `incidents.test.tsx` (`7/7`).
- Phase 5D ([investigation.test.tsx](file:///C:/Projects/wazuh-soar/frontend/src/tests/investigation.test.tsx) `5/5`):
  - Timeline category separation, timestamp distinction, and missing timestamp (`—`)
  - Evidence list, detail host/agent separation, missing `User Account` (`—`), raw JSON expand & copy
  - Notes create, edit w/ v2 revision history (`Previous: ...`), soft-delete w/ confirmation
  - Findings create & update with exact type & confidence enums
  - Audit Log read-only rendering with zero edit/delete buttons

### B. TypeScript & Production Build
Command: `npm run build` (`tsc -b && vite build`)  
Result: **PASS (`650ms`, 0 errors, 0 warnings)**
- `dist/index.html` (`0.42 kB`), `dist/assets/index-BNnaZmEv.css` (`17.23 kB`), `dist/assets/index-BHR7qwNb.js` (`390.29 kB`).

### C. Live FastAPI Backend Integration (`scripts/verify_phase5d_live.py`)
All mutating checks ran strictly on an **isolated temporary COPY** of `data/soar.db`:
- `real_db_unchanged`: **`true`**
- `note_revisions_after_edit`: `2`, `note_soft_deleted`: `true`, `note_revisions_after_delete`: `3`
- `finding_updated_confidence`: `"high"`
- `timeline_total`: `9` (event types: `alert_linked`, `alert_status_changed`, `finding_created`, `finding_updated`, `incident_created`, `note_created`, `note_deleted`, `note_updated`, `source_security_event`)
- `evidence_total`: `1`, `evidence_has_raw_alert`: `true`
- `audit_total`: `7`

---

## 6. Known Limitations

1. **No `change_reason` on note revision history:** Reflects the real backend schema (`incident_note_history`).
2. **No note undelete capability:** Not provided by the backend.
3. **Simulated identity only:** Single shared `X-API-Key` authenticates the API client, not individual human analysts.
4. **Workspace tabs default to `Timeline` on reload:** Tab selection lives in React state rather than URL query params.

---

## 7. Next Step

Phase 5D is complete and verified. **Stopped here awaiting your explicit approval before starting Phase 5E (Response Orchestration & Approval UI — simulated only).**
