import sqlite3
conn = sqlite3.connect("file:C:/Projects/wazuh-soar/data/soar.db?mode=ro", uri=True)
conn.row_factory = sqlite3.Row
print("=== TABLES & INDEXES ===")
for row in conn.execute("SELECT type, name, sql FROM sqlite_master WHERE type IN ('table', 'index') ORDER BY type, name"):
    print(f"-- {row['type']}: {row['name']}")
    if row["sql"]:
        print(row["sql"])
print("\n=== ALERTS ROWS ===")
for row in conn.execute("SELECT alert_identity, index_name, doc_id, rule_id, rule_level, agent_name, source_computer, event_id, event_record_id, event_timestamp, indexed_timestamp, status, first_seen_at, last_seen_at FROM alerts ORDER BY indexed_timestamp"):
    print(dict(row))
print("\n=== CHECKPOINTS ===")
for row in conn.execute("SELECT * FROM poll_checkpoints"):
    print(dict(row))
conn.close()
