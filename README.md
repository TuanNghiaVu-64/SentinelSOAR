# Wazuh-Based SOAR & Attack Lab

An academic Security Orchestration, Automation and Response (SOAR) platform integrated with a real **Wazuh 4.14.9** SIEM pipeline, combining an interactive **Attack Lab** (Historical Attack Replay + Synthetic Attack Simulation) with a **SOC Console** (Alerts, Incidents & Explainable Correlation, Investigation Workspace, Approval-Gated Simulated Response, and Simulated Asset Inventory).

**Status:** Complete (**Phases 1–5D & E1–E7** verified end-to-end).

## Documentation

| Guide | Purpose |
|---|---|
| [docs/architecture.md](docs/architecture.md) | System architecture, Mermaid diagram, SQLite schema v6, provenance model, Wazuh rules & REST API |
| [docs/installation.md](docs/installation.md) | Prerequisites, `.env` setup, startup order, syncing Indexer alerts & test commands |
| [docs/user_guide.md](docs/user_guide.md) | Walkthrough of Attack Lab and SOC Console workflows |
| [docs/evaluation.md](docs/evaluation.md) | Final E7 closed-loop & full **7,960-event** T1003.001 evaluation results |
| [docs/limitations.md](docs/limitations.md) | Honest academic scope boundaries & operational notes |
| [docs/final_repository_review.md](docs/final_repository_review.md) | Final cleanup audit, archived files, dependency check & verification |
| [docs/archive/](docs/archive/) | Archived historical phase reports (21) and earlier raw JSON/CSV evidence snapshots (9) |
| [frontend/README.md](frontend/README.md) | Frontend architecture, routes & commands |

## Repository Layout

```text
C:\Projects\wazuh-soar\
├── .env.example                 # Backend environment template (never commit .env)
├── .gitignore                   # Excludes secrets, DBs, WAL, backups, .venv, node_modules, dist, JSONL
├── requirements.txt             # Pinned Python 3.14 dependencies
├── data/soar.db                 # Local SQLite database (WAL, schema v6, gitignored)
├── ingest/sysmon_replay.jsonl   # Wazuh-monitored Option A JSONL file (gitignored)
├── backups/                     # Timestamped Wazuh & SQLite backups (gitignored)
├── staging/                     # Local staging artifacts (gitignored except .gitkeep)
├── wazuh/rules/                 # Custom Wazuh rules XML (100100–100142)
├── docs/                        # Consolidated guides, final E7 summary & archive/
├── scripts/                     # Active setup/eval/verification helpers + archive/
├── src/wazuh_soar/
│   ├── parser.py, normalizer.py, validator.py, replay.py, config.py, models.py
│   ├── telemetry/               # Provenance, locked JSONL delivery & dataset discovery
│   ├── simulation/              # 4 static T1003.001/T1055 scenarios & pure-Python generator
│   ├── integration/             # Strict-TLS Indexer client, query guard, normalizer, storage, poller
│   └── api/                     # FastAPI backend (v0.7.0-e4), DB migrations, repos, correlation, routes/
├── frontend/                    # React 19 + TypeScript + Vite UI (SOC Console + Attack Lab)
└── tests/                       # 10 unittest modules covering Phases 1–4D & E1–E4
```

## Quick Start (PowerShell)

```powershell
# Terminal 1 — Backend (http://127.0.0.1:8000, Swagger UI at /docs)
cd C:\Projects\wazuh-soar
.\.venv\Scripts\Activate.ps1
$env:PYTHONPATH = "C:\Projects\wazuh-soar\src"
python -m wazuh_soar.api

# Terminal 2 — Frontend (http://localhost:5173)
cd C:\Projects\wazuh-soar\frontend
npm run dev
```

For first-time setup (`.env`, `SOAR_API_KEY`, syncing Wazuh Indexer alerts, and troubleshooting), see [docs/installation.md](docs/installation.md).

## Verification Highlights

- **Backend (`unittest`):** `76` tests (`73` passed, `3` live TLS env-var tests skipped in sandbox, `0` failed)
- **Frontend (`vitest`):** `6` test files, `37` tests passed
- **Frontend Build (`tsc -b && vite build`):** clean, `0` errors
- **Live Wazuh Pipeline (Phase E7):** Closed-loop synthetic workflow (`active → isolated`, self-approval blocked `409`) + full `7,960`-event T1003.001 replay (`7,960/7,960` delivered, `0` failed, `223` alerts indexed: `163` EID 10, `37` EID 8, `17` EID 1, `6` EID 11)
