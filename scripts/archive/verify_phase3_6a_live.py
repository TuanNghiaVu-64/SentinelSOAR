"""Verify Phase 3.6A live alerts in Wazuh Indexer without modifying data/soar.db."""

from __future__ import annotations

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.integration import (
    AlertQueryFilter,
    WazuhIndexerClient,
    build_alert_search_body,
    load_config,
)


def main() -> int:
    cfg = load_config()
    client = WazuhIndexerClient(cfg)
    body = build_alert_search_body(AlertQueryFilter(rule_groups=["sysmon_replay"]), page_size=100)
    res = client.search_alerts_page(body)
    hits = res["hits"]["hits"]
    print("TOTAL_INDEXER_SYSMON_REPLAY_HITS:", res["hits"]["total"])

    p36a_hits = [
        h for h in hits
        if h["_source"].get("data", {}).get("soar_replay", {}).get("test_batch") == "phase3_6a"
    ]
    p2_hits = [
        h for h in hits
        if h["_source"].get("data", {}).get("soar_replay", {}).get("test_batch") != "phase3_6a"
    ]
    print("PHASE2_ALERTS_REMAINING:", len(p2_hits))
    print("PHASE3_6A_INDEXER_ALERTS:", len(p36a_hits))

    manifest_path = PROJECT_ROOT / "staging" / "phase3_6a_batch_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    actual_by_rid = {}
    for h in p36a_hits:
        s = h["_source"]
        rid = s["data"]["win"]["system"]["eventRecordID"]
        actual_by_rid[rid] = (h["_index"], h["_id"], s)

    all_ok = True
    print("\n--- EXPECTED VS ACTUAL (ALL 16 EVENTS) ---")
    for m in manifest:
        rid = m["event_record_id"]
        exp_r = m["expected_rule"]
        exp_l = m["expected_level"]
        exp_alert = m["expected_alert"]
        cat = m["category"]
        found = actual_by_rid.get(rid)
        if not exp_alert:
            ok = found is None
            if ok:
                status = "PASS (suppressed)"
                act_str = "NO_ALERT"
            else:
                act_str = f"{found[2]['rule']['id']}:lvl{found[2]['rule']['level']}"
                status = f"FAIL (unexpected alert {act_str})"
            print(f"  RID={rid:6s} | {cat:48s} | exp={exp_r}:lvl{exp_l:<2d} | act={act_str:14s} | {status}")
        elif found is None:
            ok = False
            print(f"  RID={rid:6s} | {cat:48s} | exp={exp_r}:lvl{exp_l:<2d} | act=MISSING        | FAIL")
        else:
            idx, doc_id, s = found
            act_r = s["rule"]["id"]
            act_l = s["rule"]["level"]
            mitre = s["rule"].get("mitre", {}).get("id", [])
            comp = s["data"]["win"]["system"]["computer"]
            agent = s["agent"]["name"]
            sys_ts = s["data"]["win"]["system"]["systemTime"]
            idx_ts = s.get("@timestamp", "")
            ok = act_r == exp_r and act_l == exp_l
            verdict = "PASS" if ok else "FAIL"
            print(
                f"  RID={rid:6s} | {cat:48s} | exp={exp_r}:lvl{exp_l:<2d} | "
                f"act={act_r}:lvl{act_l:<2d} mitre={mitre} agent={agent} comp={comp} "
                f"sysTime={sys_ts} indexed={idx_ts} | {verdict}"
            )
        if not ok:
            all_ok = False

    print("\nALL_16_LIVE_CHECKS_PASSED:", all_ok)
    out_file = PROJECT_ROOT / "docs" / "phase3_6a_live_alerts.json"
    out_file.write_text(json.dumps(p36a_hits, indent=2), encoding="utf-8")
    print(f"Saved {len(p36a_hits)} live Indexer alert docs to {out_file}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
