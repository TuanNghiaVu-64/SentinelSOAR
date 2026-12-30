# Phase 3 Report — Wazuh Indexer Integration Module

## 1. Architecture & Modules
All Phase 3 code lives in the dedicated subpackage `src/wazuh_soar/integration/` (leaving Phase 1 modules untouched, Python 3.14 standard library only — zero new external dependencies).

| Module | Responsibility |
|---|---|
| `config.py` | Env & `.env` loader (stdlib), enforces `https://`, validates index pattern & CA path, hides passwords from `repr()` |
| `models.py` | Typed dataclasses (`AlertQueryFilter`, `NormalizedAlert`, `PollCheckpoint`, `PollResult`) & error hierarchy |
| `indexer_client.py` | Strict HTTPS client (`CERT_REQUIRED` + `check_hostname=True`), optional SNI/SAN `tls_server_name`, explicit `allow_legacy_ca_key_usage` opt-in |
| `query.py` | `wazuh-alerts-4.x-*` index-pattern guard, OpenSearch DSL filter builder, `search_after` pagination |
| `deduplication.py` | Canonical stable identity `f"{_index}::{_id}"` |
| `normalizer.py` | Raw hit → `NormalizedAlert` (`null` for missing fields, preserves untouched `raw_alert`) |
| `storage.py` | SQLite WAL persistence (`alerts` + `poll_checkpoints`), transactions, `UNIQUE(index_name, doc_id)` |
| `poller.py` | Overlapping-window incremental poller with non-regressing checkpoint recovery |
| `__main__.py` | CLI: `check`, `poll`, `list`, `export-sample` |

## 2. TLS Verification Findings (Important!)
Two real-world certificate details were discovered and handled **without disabling TLS verification**:
1. **Hostname SAN mismatch:** `wazuh.indexer.pem` only lists `DNS:wazuh.indexer` in its Subject Alternative Name (not `localhost` or `127.0.0.1`). Connecting via `127.0.0.1:9200` with `WAZUH_INDEXER_TLS_SERVER_NAME=wazuh.indexer` verifies the certificate SAN against `wazuh.indexer` (same mechanism as `curl --resolve`) while keeping `check_hostname = True`. *(Alternative: add `127.0.0.1 wazuh.indexer` to `C:\Windows\System32\drivers\etc\hosts` and set `WAZUH_INDEXER_URL=https://wazuh.indexer:9200`.)*
2. **Python 3.14 `VERIFY_X509_STRICT`:** Stock `wazuh-docker` `root-ca.pem` contains `subjectKeyIdentifier`, `authorityKeyIdentifier`, and `basicConstraints`, but omits the X.509 `keyUsage` extension. Python 3.13+/3.14 enables OpenSSL's `VERIFY_X509_STRICT` by default, which rejects that CA. Setting `WAZUH_INDEXER_ALLOW_LEGACY_CA_KEY_USAGE=true` (defaults to `false`) clears **only** `VERIFY_X509_STRICT`; cryptographic CA signature verification (`CERT_REQUIRED`), expiry checks, and SAN hostname verification (`check_hostname=True`) stay strictly enforced — proven by `test_live_invalid_ca_cert_rejected`.

## 3. SQLite Schema (`data/soar.db`)
- **`alerts`:** `alert_identity PRIMARY KEY` (`<index>::<doc_id>`), `index_name`, `doc_id`, `UNIQUE(index_name, doc_id)`, normalized rule/MITRE/agent/event/process/access columns (nullable when absent), `raw_json`, `first_seen_at`, `last_seen_at`, `status` (default `'new'`). Indexed on `rule_level`, `status`, `event_timestamp`, `indexed_timestamp`, `agent_name`, `source_computer`.
- **`poll_checkpoints`:** `checkpoint_name PRIMARY KEY`, `last_timestamp`, `last_doc_id`, `last_index_name`, `overlap_seconds`, `total_polls`, `last_poll_at`.

## 4. How the Indexer API & Incremental Polling Work
1. The client sends authenticated `POST /wazuh-alerts-4.x-*/_search` requests restricted by `validate_alert_index_pattern()` (rejecting `*`, `.kibana*`, `.opendistro_security`, `wazuh-monitoring-*`, `..`).
2. Queries sort deterministically by `[{"@timestamp": "asc"}, {"_id": "asc"}]` and paginate with `search_after` so no document is skipped even when multiple alerts share the exact same millisecond (like `cD4EwaIBpkEhI5yTyrbo` and `cT4EwaIBpkEhI5yTyrbo` at `2026-12-29T08:57:16.102Z`).
3. On each poll, `window_start = checkpoint.last_timestamp - overlap_seconds` (default `300s`). Re-reading the overlap window catches **late-arriving alerts** and **same-timestamp alerts**, while `INSERT OR IGNORE` on `(_index, _id)` prevents duplicates (updating only `last_seen_at`).
4. The checkpoint advances to the maximum `@timestamp` observed **only after** all pages commit to SQLite, and never regresses backward.

## 5. Verification Results
- **Automated suite (`python -m unittest discover -s tests -v`):** **`Ran 15 tests in 0.948s — OK`** (includes Phase 1 tests, unit tests, and 3 live TLS/auth/invalid-CA tests against `https://127.0.0.1:9200`).
- **Live CLI check:** `cluster_name: "wazuh-cluster"`, `version: "7.10.2"`, `tls_verified: true`.
- **Repeated poll evidence (`--rule-group sysmon_replay --page-size 2`):**
  - Poll 1: `pages_fetched=2`, `fetched_count=3`, `inserted_count=3`, `duplicate_count=0`, `total_alerts_in_db=3`
  - Poll 2 (`window_start=2026-12-29T08:52:16.116000Z`): `pages_fetched=2`, `fetched_count=3`, **`inserted_count=0`**, **`duplicate_count=3`**, **`total_alerts_in_db=3`**
- **Sample normalized output:** [phase3_sample_normalized_alerts.json](phase3_sample_normalized_alerts.json)
- **Setup instructions:** Copy `.env.example` to `.env`, set `WAZUH_INDEXER_USERNAME` and `WAZUH_INDEXER_PASSWORD`, then run `python -m wazuh_soar.integration check` and `python -m wazuh_soar.integration poll`.
