# User Guide — Attack Lab & SOC Console

## 1. Authenticate (Overview `/`)

1. Start the backend and frontend (see [installation.md](installation.md)).
2. Check **Overview** to confirm Database (`ok`, schema `v6`) and Wazuh Indexer (`ok`, TLS `Verified`).
3. Enter your local `SOAR_API_KEY` in the **API Client Authentication** panel and click **Verify Key**. The key lives strictly in browser memory and clears on reload.

## 2. Attack Lab

- **Lab Overview (`/lab`):** View available datasets, synthetic scenarios, and total execution runs.
- **Historical Replay (`/lab/replay`):**
  - Browse T1003.001 files; non-Sysmon formats are visibly marked **Unsupported**.
  - Inspect SHA-256, event count, malformed count, timestamps, and Event ID distribution.
  - Set `Operator`, batch `Limit`, `Offset`, `Speed` (`0` = fast batch), `Max Delay`, optional LSASS-only filter, and duplicate skipping.
  - Click **Start Historical Replay** to launch a read-only run (`mode=historical_replay`, `synthetic=false`, original timestamps & hostnames preserved).
- **Synthetic Simulation (`/lab/simulate`):**
  - Choose among 4 static scenarios (`syn_lsass_procdump`, `syn_taskmgr_lsass_dump`, `syn_lsass_remote_thread`, `syn_creddump_cmdline`).
  - Review step-by-step Event IDs and expected Wazuh rules (`100100–100142`).
  - Optionally customize host (blank generates a unique `sim-win-<suffix>.lab.local`), user, tool image, LSASS PID, and step delay.
  - Click **Launch Synthetic Simulation** — emits Sysmon-shaped JSON only and automatically registers simulated `host`, `user`, `process`, and `file` assets.
- **Runs & Provenance (`/lab/runs`, `/lab/runs/:runId`):**
  - Track progress (live auto-poll while `running`), stop active runs safely, inspect **Generated Telemetry** vs **Linked Wazuh Alerts**, and jump directly to **Simulated Assets**.

## 3. SOC Console

- **Alerts (`/alerts`, `/alerts/:alertId`):**
  - Server-side pagination and filters (severity level, rule ID/group, host, agent, status, MITRE ID, original/indexed timestamps, `source_mode`, `run_id`).
  - Provenance badge links straight back to `/lab/runs/:runId`.
  - Alert detail separates original Sysmon event time from Wazuh indexed time, collecting agent from source host, shows untouched raw Wazuh JSON (copyable), records status changes with audit history, and links to **Request Response**.
- **Incidents & Correlation (`/incidents`, `/incidents/:incidentId`):**
  - Manually create incidents (severity and priority are independent fields), update lifecycle (`new → investigating → contained → resolved → closed`), and link/unlink alerts (unlinking preserves original alerts).
  - Use the **Correlation** tab to request explainable suggestions based on host, user, process, MITRE technique, time window, and event sequence. Correlation never auto-creates incidents.
- **Investigation Workspace (`/investigations`, `/incidents/:incidentId/investigation`):**
  - Five tabs: **Timeline** (security telemetry, incident lifecycle, alert status history, analyst actions, response actions), **Evidence** (paginated raw Wazuh JSON), **Notes** (immutable revision history & soft delete), **Findings** (explicit types & confidence), and append-only **Audit Log**.
- **Response Center (`/response`):**
  - Pick from the 6 static actions (`isolate_host`, `disable_user`, `terminate_process`, `quarantine_file`, `block_ip`, `collect_forensics`), link an Incident/Alert and compatible Simulated Asset, and submit for approval.
  - **Separation of Duties:** Reviewer name must differ from requester name (enforced visually and server-side with HTTP `409`).
  - Execute approved actions to update the simulated asset state atomically (`simulation: true`, `real_endpoint_modified: false`).
- **Simulated Assets (`/assets`):**
  - Filter simulated hosts, users, processes, files, and IPs (`?run_id=` supported).
  - Create manual test fixtures without running a simulation.
  - Open **Event Ledger** on any asset to inspect its append-only SQLite transition history.
