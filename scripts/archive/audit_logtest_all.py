"""Phase 3.5 offline rule evaluation against Wazuh 4.14.9 `wazuh-logtest`.

Sends the exact JSONL shape produced by `wazuh_soar.normalizer.to_wazuh_json()`
into `wazuh-logtest` (read-only analysisd test session; does NOT ingest into
alerts.json, Indexer, or modify any Wazuh config/rules).

Note on newlines: Because `wazuh-logtest` reads one event per line, `json.dumps()`
naturally escapes embedded newlines inside `CommandLine` as `\\n` (matching our
production `sysmon_replay.jsonl` format!).

Outputs:
- `docs/detection_validation_summary.json`
- `docs/detection_validation_matrix.csv`
"""

from __future__ import annotations

import csv
import json
import re
import subprocess
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.config import DEFAULT_DATASET_PATH
from wazuh_soar.normalizer import is_lsass_target_event, to_wazuh_json
from wazuh_soar.parser import parse_xml_log_file

_DECODER_RE = re.compile(r"^\s*name:\s*'([^']*)'")
_RULE_ID_RE = re.compile(r"^\s*id:\s*'([^']*)'")
_RULE_LVL_RE = re.compile(r"^\s*level:\s*'([^']*)'")
_RULE_DESC_RE = re.compile(r"^\s*description:\s*'(.*)'\s*$")
_RULE_GROUPS_RE = re.compile(r"^\s*groups:\s*'(\[.*\])'")
_MITRE_RE = re.compile(r"^\s*mitre\.id:\s*'(\[.*\])'")


def parse_logtest_output(raw_text: str) -> List[Dict[str, Any]]:
    """Parse sequential `wazuh-logtest` event blocks into structured dicts."""
    blocks = raw_text.split("**Phase 1: Completed pre-decoding.")
    results: List[Dict[str, Any]] = []
    for block in blocks[1:]:
        decoder = None
        rule_id = None
        level = None
        desc = None
        groups = None
        mitre_ids = None
        alert_generated = "**Alert to be generated." in block

        phase = 1
        for line in block.splitlines():
            if "**Phase 2:" in line:
                phase = 2
                continue
            if "**Phase 3:" in line:
                phase = 3
                continue
            if phase == 2 and decoder is None:
                m = _DECODER_RE.match(line)
                if m:
                    decoder = m.group(1)
            elif phase == 3:
                if rule_id is None:
                    m = _RULE_ID_RE.match(line)
                    if m:
                        rule_id = m.group(1)
                if level is None:
                    m = _RULE_LVL_RE.match(line)
                    if m:
                        level = int(m.group(1))
                if desc is None:
                    m = _RULE_DESC_RE.match(line)
                    if m:
                        desc = m.group(1)
                if groups is None:
                    m = _RULE_GROUPS_RE.match(line)
                    if m:
                        groups = m.group(1)
                if mitre_ids is None:
                    m = _MITRE_RE.match(line)
                    if m:
                        mitre_ids = m.group(1)

        results.append(
            {
                "decoder": decoder,
                "rule_id": rule_id,
                "level": level,
                "description": desc,
                "groups": groups,
                "mitre_ids": mitre_ids,
                "alert_generated": alert_generated,
            }
        )
    return results


def run_logtest_batch(lines: List[str]) -> List[Dict[str, Any]]:
    """Run one chunk of JSONL lines through `wazuh-logtest`."""
    payload = ("\n".join(lines) + "\n").encode("utf-8")
    proc = subprocess.run(
        ["docker", "exec", "-i", "single-node-wazuh.manager-1", "/var/ossec/bin/wazuh-logtest"],
        input=payload,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"wazuh-logtest failed (exit {proc.returncode}): "
            f"{proc.stderr.decode('utf-8', errors='replace')[:500]}"
        )
    out_text = proc.stderr.decode("utf-8", errors="replace")
    if not out_text.strip():
        out_text = proc.stdout.decode("utf-8", errors="replace")
    parsed = parse_logtest_output(out_text)
    if len(parsed) != len(lines):
        raise RuntimeError(
            f"Output block count mismatch: sent {len(lines)}, parsed {len(parsed)}"
        )
    return parsed


def main() -> None:
    t0 = time.time()
    print("Parsing full dataset with existing wazuh_soar.parser...")
    parse_res = parse_xml_log_file(DEFAULT_DATASET_PATH)
    events = parse_res.events
    print(f"Parsed {len(events)} events (malformed={len(parse_res.malformed)}, multiline={len(parse_res.multiline_events)})")

    # Serialize all 7,960 events using the exact production replay function
    json_lines = [
        json.dumps(to_wazuh_json(ev), ensure_ascii=False)
        for ev in events
    ]

    # Run all 7,960 events through wazuh-logtest in batches of 500
    chunk_size = 500
    all_results: List[Dict[str, Any]] = []
    for start in range(0, len(json_lines), chunk_size):
        chunk = json_lines[start : start + chunk_size]
        t_c = time.time()
        batch_res = run_logtest_batch(chunk)
        all_results.extend(batch_res)
        print(f"  logtest batch {start + 1}-{start + len(chunk)}/{len(json_lines)} done in {time.time() - t_c:.1f}s")

    # Aggregate results
    rule_counts = Counter((r["rule_id"], r["level"], r["alert_generated"]) for r in all_results)
    decoder_counts = Counter(r["decoder"] for r in all_results)
    eid_rule_counts: Dict[str, Counter[str]] = defaultdict(Counter)

    # Track LSASS EID 10 breakdown by (rule_id, source, access)
    lsass_eid10_outcomes = Counter()
    eid8_outcomes = Counter()
    unexpected_rule_events = []

    for ev, r in zip(events, all_results):
        eid = ev.system.event_id or "MISSING"
        rid_key = f"{r['rule_id']}:lvl{r['level']}"
        eid_rule_counts[eid][rid_key] += 1

        if eid == "10" and is_lsass_target_event(ev):
            lsass_eid10_outcomes[
                (
                    r["rule_id"],
                    r["level"],
                    ev.event_data.get("SourceImage", ""),
                    ev.event_data.get("GrantedAccess", ""),
                    ev.system.computer or "",
                )
            ] += 1
        if eid == "8":
            eid8_outcomes[
                (
                    r["rule_id"],
                    r["level"],
                    ev.event_data.get("SourceImage", ""),
                    ev.event_data.get("TargetImage", ""),
                )
            ] += 1
        if r["rule_id"] not in ("100100", "100110", "100112", "100113", "100114", "100115", "100120", "100122"):
            unexpected_rule_events.append((eid, ev.system.event_record_id, r["rule_id"], r["level"], r["description"]))

    out_raw = PROJECT_ROOT / "staging" / "phase3_5_logtest_all_summary.json"
    out_raw.parent.mkdir(parents=True, exist_ok=True)
    summary = {
        "total_events_tested": len(all_results),
        "elapsed_seconds": round(time.time() - t0, 2),
        "decoder_counts": dict(decoder_counts.most_common()),
        "rule_counts": [
            {"rule_id": k[0], "level": k[1], "alert_generated": k[2], "count": v}
            for k, v in rule_counts.most_common()
        ],
        "eid_rule_matrix": {
            eid: dict(cnt.most_common())
            for eid, cnt in sorted(eid_rule_counts.items(), key=lambda x: int(x[0]) if x[0].isdigit() else 999)
        },
        "lsass_eid10_outcomes": [
            {
                "rule_id": k[0],
                "level": k[1],
                "source_image": k[2],
                "granted_access": k[3],
                "computer": k[4],
                "count": v,
            }
            for k, v in lsass_eid10_outcomes.most_common()
        ],
        "eid8_outcomes": [
            {
                "rule_id": k[0],
                "level": k[1],
                "source_image": k[2],
                "target_image": k[3],
                "count": v,
            }
            for k, v in eid8_outcomes.most_common()
        ],
        "non_custom_rule_matches_count": len(unexpected_rule_events),
        "non_custom_rule_matches_by_eid": dict(Counter(x[0] for x in unexpected_rule_events).most_common()),
        "non_custom_rule_matches_sample": unexpected_rule_events[:25],
    }
    out_raw.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(f"\n=== ALL {len(all_results)} EVENTS EVALUATED IN {summary['elapsed_seconds']}s ===")
    print("Decoders:", summary["decoder_counts"])
    print("Rule counts:")
    for item in summary["rule_counts"]:
        print(f"  rule={item['rule_id']} lvl={item['level']} alert={item['alert_generated']} count={item['count']}")
    print("\nEID -> Rule matrix:")
    for eid, mp in summary["eid_rule_matrix"].items():
        print(f"  EID {eid:2s}: {mp}")
    print("\nLSASS EID 10 outcomes:")
    for item in summary["lsass_eid10_outcomes"]:
        print(f"  n={item['count']:3d} rule={item['rule_id']} lvl={item['level']:2d} acc={item['granted_access']:9s} comp={item['computer']} src={item['source_image']}")
    print("\nEID 8 outcomes:")
    for item in summary["eid8_outcomes"]:
        print(f"  n={item['count']:3d} rule={item['rule_id']} lvl={item['level']:2d} {item['source_image']} -> {item['target_image']}")
    print("\nNon-custom rule matches (count):", summary["non_custom_rule_matches_count"])
    print("Non-custom rule matches by EID:", summary["non_custom_rule_matches_by_eid"])


if __name__ == "__main__":
    main()
