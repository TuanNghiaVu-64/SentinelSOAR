# Wazuh SOAR Frontend (SOC Console & Attack Lab)

React 19 + TypeScript + Vite console for the academic Wazuh-based SOAR & Attack Lab platform.

> **Current Status:** Complete (**Phases 5A–5D & E5–E6**). All placeholder routes have been replaced with live REST-backed modules.

## Architecture

- Communicates **exclusively** with the FastAPI backend over HTTP REST (`/api/v1/`).
- Never accesses SQLite directly and contains zero mock operational data.
- `X-API-Key` is held **only in React memory** (`useState`) — never persisted to `localStorage`, `sessionStorage`, or cookies.
- `X-API-Key` authenticates the API *client* (`api_key_client`), not an individual human user.

## Routes

### SOC Console
- `/` — **Overview:** live `GET /api/v1/health` status and in-memory `X-API-Key` verification.
- `/alerts`, `/alerts/:alertId` — **Alerts:** server-side pagination & filters (incl. `source_mode`, `run_id`), provenance badges, raw Wazuh JSON viewer, status workflow, and link to Request Response.
- `/incidents`, `/incidents/:incidentId` — **Incidents & Correlation:** CRUD, lifecycle workflow, alert link/unlink, explainable correlation with explicit manual promotion, and link to Request Response.
- `/investigations`, `/incidents/:incidentId/investigation` — **Investigation Workspace:** Timeline, Evidence Explorer, Notes w/ history & soft delete, Findings, and append-only Audit Log.
- `/response` — **Response Center:** 6-action static catalog, compatible simulated asset picker, visible Separation-of-Duties warning, Approve/Reject/Cancel/Execute, simulation results & history.
- `/assets` — **Simulated Assets:** filterable inventory (`host`, `user`, `process`, `file`, `ip`), manual fixture creation, `?run_id=` cross-link, and append-only Event Ledger.

### Attack Lab
- `/lab` — **Lab Overview:** dataset, scenario, and run counts + provenance notices.
- `/lab/replay` — **Historical Replay:** read-only T1003.001 dataset inspection & bounded replay controls.
- `/lab/simulate` — **Synthetic Simulation:** 4 T1003.001/T1055 scenarios with expected Wazuh rules & safe customization.
- `/lab/runs`, `/lab/runs/:runId` — **Runs & Provenance:** live progress, stop controls, Generated Telemetry, Linked Wazuh Alerts, and Simulated Assets cross-link.

## Startup & Commands

See [../docs/installation.md](../docs/installation.md) for full backend + frontend setup.

```powershell
cd C:\Projects\wazuh-soar\frontend
Copy-Item .env.example .env   # contains VITE_API_BASE_URL=http://127.0.0.1:8000 only
npm install
npm run dev                   # http://localhost:5173
npm test -- --run             # Vitest (37 tests)
npm run build                 # tsc -b && vite build
```
