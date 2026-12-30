# Installation & Startup Guide

## 1. Prerequisites

- **OS:** Windows 11
- **Python:** 3.14 (project venv at `C:\Projects\wazuh-soar\.venv`)
- **Node.js:** LTS (`v26.15.1` / `npm 11.21.3` verified; `C:\Program Files\nodejs` on `PATH`)
- **Wazuh Stack:** Wazuh 4.14.9 Docker single-node (`single-node-wazuh.manager-1`, `indexer-1`, `dashboard-1`)
- **Windows Agent:** Wazuh Agent 4.14.9 (`GooningMachine`, ID `001`) monitoring `C:\Projects\wazuh-soar\ingest\sysmon_replay.jsonl` (`log_format=json`)
- **Historical Dataset:** `C:\Projects\attack_data\datasets\attack_techniques\T1003.001\atomic_red_team\` (read-only)

## 2. Backend Setup

```powershell
cd C:\Projects\wazuh-soar

# Create and activate venv (skip creation if .venv already exists)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Create local environment file (NEVER commit .env!)
Copy-Item .env.example .env

# Generate a strong random local SOAR_API_KEY
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Edit `C:\Projects\wazuh-soar\.env` and populate:
- `WAZUH_INDEXER_URL=https://127.0.0.1:9200`
- `WAZUH_INDEXER_TLS_SERVER_NAME=wazuh.indexer`
- `WAZUH_INDEXER_ALLOW_LEGACY_CA_KEY_USAGE=true` *(stock wazuh-docker CA lacks `keyUsage` extension; TLS verification remains `CERT_REQUIRED`)*
- `WAZUH_INDEXER_CA_CERT=C:\Projects\wazuh-docker\single-node\config\wazuh_indexer_ssl_certs\root-ca.pem`
- `WAZUH_INDEXER_USERNAME` and `WAZUH_INDEXER_PASSWORD`
- `SOAR_API_KEY` (your generated key)

## 3. Frontend Setup

```powershell
cd C:\Projects\wazuh-soar\frontend
Copy-Item .env.example .env
# frontend/.env contains ONLY: VITE_API_BASE_URL=http://127.0.0.1:8000
# NEVER put SOAR_API_KEY in frontend/.env!
npm install
```

## 4. Starting the Platform (Two Terminals)

**Terminal 1 — FastAPI Backend (`http://127.0.0.1:8000`, Swagger UI at `/docs`):**
```powershell
cd C:\Projects\wazuh-soar
.\.venv\Scripts\Activate.ps1
$env:PYTHONPATH = "C:\Projects\wazuh-soar\src"
python -m wazuh_soar.api
```

**Terminal 2 — React + Vite Frontend (`http://localhost:5173`):**
```powershell
cd C:\Projects\wazuh-soar\frontend
npm run dev
```

Open `http://localhost:5173`, navigate to **Overview**, and enter your `SOAR_API_KEY` in the authentication panel (held in React memory only).

## 5. Syncing Alerts from Wazuh Indexer

Wazuh Indexer holds all live `sysmon_replay` alerts (`248` as of Phase E7 evaluation). To pull them into `data/soar.db`:

```powershell
$headers = @{ "X-API-Key" = "YOUR_SOAR_API_KEY" }
Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/v1/alerts/sync" -Headers $headers -ContentType "application/json" -Body "{}"
```

## 6. Running Automated Tests & Production Build

```powershell
# Backend (temp DBs only; 3 live Indexer TLS tests skip unless env vars are set)
cd C:\Projects\wazuh-soar
$env:PYTHONPATH = "C:\Projects\wazuh-soar\src"
.\.venv\Scripts\python.exe -m unittest discover -s tests -v

# Frontend tests & build
cd C:\Projects\wazuh-soar\frontend
npm test -- --run
npm run build
```

## 7. Wazuh Agent Configuration Reference

If configuring a fresh Windows agent, [configure_agent_localfile.ps1](../scripts/configure_agent_localfile.ps1) backs up `ossec.conf`, validates XML syntax, adds the JSON `<localfile>` block for `ingest/sysmon_replay.jsonl`, and restarts `WazuhSvc`.
