"""Read-only Step 1 pre-implementation audit for Phase 4B."""

from __future__ import annotations

import json
import sqlite3

conn = sqlite3.connect("file:C:/Projects/wazuh-soar/data/soar.db?mode=ro", uri=True)
conn.row_factory = sqlite3.Row

print("=== TABLES ===")
for r in conn.execute("SELECT name, sql FROM sqlite_master WHERE type='table' ORDER BY name"):
    print(f"-- {r['name']}")
    print(r["sql"])

print("\n=== SCHEMA_MIGRATIONS ===")
for r in conn.execute("SELECT * FROM schema_migrations"):
    print(dict(r))

print("\n=== ALL 17 ALERTS: CORRELATION-RELEVANT FIELDS ===")
for r in conn.execute(
    "SELECT alert_identity, rule_id, rule_level, mitre_ids_json, source_computer, "
    "event_id, event_record_id, event_timestamp, indexed_timestamp, source_image, "
    "target_image, granted_access, status, raw_json FROM alerts ORDER BY source_computer, event_timestamp"
):
    raw = json.loads(r["raw_json"])
    ed = raw.get("data", {}).get("win", {}).get("eventdata", {})
    sys_d = raw.get("data", {}).get("win", {}).get("system", {})
    src_img = r["source_image"] or ed.get("image") or "-"
    tgt_img = r["target_image"] or ed.get("targetFilename") or "-"
    src_guid = ed.get("sourceProcessGUID") or ed.get("sourceProcessGuid") or ed.get("processGuid") or "-"
    tgt_guid = ed.get("targetProcessGUID") or ed.get("targetProcessGuid") or "-"
    user = ed.get("user") or "-"
    sec_uid = sys_d.get("securityUserID") or "-"
    print(
        f"RID={r['event_record_id']:6s} EID={r['event_id']:2s} rule={r['rule_id']} lvl={r['rule_level']:2d} "
        f"comp={r['source_computer']} ts={r['event_timestamp']} mitre={r['mitre_ids_json']} "
        f"user={user} secUid={sec_uid} src={src_img} tgt={tgt_img} srcGuid={src_guid} tgtGuid={tgt_guid}"
    )

print("\n=== CHECKPOINTS ===")
for r in conn.execute("SELECT * FROM poll_checkpoints"):
    print(dict(r))

conn.close()
