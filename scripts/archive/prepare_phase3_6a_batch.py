"""Extract the 16-event Phase 3.6A representative live-verification batch across 7 categories.

Avoids duplicating Phase 2 events (RID 924, 5435, 5249) so every newly indexed
alert belongs cleanly to Phase 3.6A while Phase 2 alerts remain intact.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.config import DEFAULT_STAGING_DATASET_COPY, DEFAULT_STAGING_DIR
from wazuh_soar.normalizer import to_wazuh_json
from wazuh_soar.parser import parse_xml_log_file

BATCH_SPECS: List[Tuple[str, str, str, str, int]] = [
    # Category 1: Boot-time routine OS LSASS access (Proposal 1)
    ("win-dc-807.attackrange.local", "721", "1. Boot wininit LSASS", "100118", 3),
    ("win-dc-807.attackrange.local", "722", "1. Boot csrss LSASS", "100116", 3),
    # Category 2: Task Manager LSASS memory dump (Proposal 2)
    ("win-dc-262.attackrange.local", "205113", "2. TaskMgr dbgcore LSASS dump", "100117", 12),
    # Category 3: PowerShell LSASS limited-read review (Proposal 5)
    ("win-dc-807.attackrange.local", "1122", "3. PowerShell LSASS 0x1410 review", "100119", 8),
    # Category 4: EID 1 behavior-based credential dumping (Proposal 6)
    ("win-dc-807.attackrange.local", "5581", "4. EID 1 mimikatz sekurlsa offline", "100132", 12),
    ("win-dc-807.attackrange.local", "5608", "4. EID 1 pypykatz live lsa", "100132", 12),
    ("win-dc-807.attackrange.local", "5535", "4. EID 1 rundll32 comsvcs MiniDump", "100132", 12),
    # Category 5: EID 1 supplementary tool/wrapper & negative control (Proposal 6)
    ("win-dc-807.attackrange.local", "5118", "5. EID 1 wce.exe binary", "100133", 10),
    ("win-dc-807.attackrange.local", "5104", "5. EID 1 cmd wrapper wce -o", "100135", 8),
    ("win-dc-807.attackrange.local", "96", "5. EID 1 ordinary PS EncodedCommand (suppressed)", "100130", 0),
    # Category 6: EID 11 LSASS/Dumpert dump file creation (Proposal 7)
    ("win-dc-262.attackrange.local", "205112", "6. EID 11 TaskMgr lsass (2).DMP", "100142", 10),
    ("win-dc-807.attackrange.local", "5575", "6. EID 11 Dumpert dumpert.dmp", "100142", 10),
    # Category 7: Existing rule regression & suppression controls
    ("win-dc-262.attackrange.local", "180245", "7. Regression notprocdump64 LSASS 0x1fffff", "100115", 12),
    ("win-dc-807.attackrange.local", "5232", "7. Regression EID 8 remote thread LSASS", "100122", 12),
    ("win-dc-262.attackrange.local", "204850", "7. Regression TaskMgr UI 0x1410 review", "100114", 7),
    ("win-dc-807.attackrange.local", "34", "7. Regression non-LSASS EID 10 (suppressed)", "100110", 0),
]


def main() -> None:
    res = parse_xml_log_file(DEFAULT_STAGING_DATASET_COPY)
    index = {(e.system.computer or "", e.system.event_record_id or ""): e for e in res.events}

    now = datetime.now(timezone.utc).isoformat()
    out_path = DEFAULT_STAGING_DIR / "phase3_6a_batch.jsonl"
    manifest_path = DEFAULT_STAGING_DIR / "phase3_6a_batch_manifest.json"
    manifest = []

    with out_path.open("w", encoding="utf-8", newline="\n") as handle:
        for comp, rid, category, exp_rule, exp_lvl in BATCH_SPECS:
            ev = index[(comp, rid)]
            doc = to_wazuh_json(ev, replayed_at=now)
            doc["soar_replay"]["test_batch"] = "phase3_6a"
            handle.write(json.dumps(doc, ensure_ascii=False) + "\n")
            manifest.append(
                {
                    "computer": comp,
                    "event_record_id": rid,
                    "event_id": ev.system.event_id,
                    "system_time": ev.system.time_created,
                    "category": category,
                    "expected_rule": exp_rule,
                    "expected_level": exp_lvl,
                    "expected_alert": exp_lvl >= 3,
                    "fingerprint": ev.record_fingerprint,
                }
            )

    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Wrote {len(manifest)} events to {out_path}")
    print(f"Wrote manifest to {manifest_path}")


if __name__ == "__main__":
    main()
