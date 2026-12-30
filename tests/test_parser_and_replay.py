"""Unit and dataset-validation tests for Phase 1 parser, normalizer, and replay."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from wazuh_soar.config import DEFAULT_DATASET_PATH
from wazuh_soar.normalizer import (
    chronological_sort_key,
    parse_windows_timestamp_ns,
    to_normalized_dict,
    to_wazuh_json,
)
from wazuh_soar.parser import parse_xml_log_file
from wazuh_soar.replay import ReplayConfig, create_staging_copy, run_replay, sha256_file
from wazuh_soar.validator import validate_dataset

SINGLE_LINE_LSASS_XML = (
    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
    "<System><Provider Name='Microsoft-Windows-Sysmon' Guid='{5770385F-C22A-43E0-BF4C-06F5698FFBD9}'/>"
    "<EventID>10</EventID><Version>3</Version><Level>4</Level><Task>10</Task><Opcode>0</Opcode>"
    "<Keywords>0x8000000000000000</Keywords>"
    "<TimeCreated SystemTime='2020-11-03T15:50:18.664395100Z'/>"
    "<EventRecordID>42</EventRecordID><Correlation/>"
    "<Execution ProcessID='5112' ThreadID='748'/>"
    "<Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
    "<Computer>win-dc-807.attackrange.local</Computer>"
    "<Security UserID='S-1-5-18'/></System>"
    "<EventData><Data Name='RuleName'>-</Data>"
    "<Data Name='UtcTime'>2020-11-03 15:50:18.654</Data>"
    "<Data Name='SourceImage'>C:\\AtomicRedTeam\\atomics\\T1003.001\\bin\\procdump64.exe</Data>"
    "<Data Name='TargetImage'>C:\\Windows\\system32\\lsass.exe</Data>"
    "<Data Name='GrantedAccess'>0x1fffff</Data>"
    "<Data Name='EmptyField'></Data>"
    "<Data Name='CallTrace'>C:\\Windows\\SYSTEM32\\ntdll.dll+a5a94</Data>"
    "</EventData></Event>"
)

MULTILINE_EID1_XML = (
    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
    "<System><Provider Name='Microsoft-Windows-Sysmon' Guid='{5770385F-C22A-43E0-BF4C-06F5698FFBD9}'/>"
    "<EventID>1</EventID><Version>5</Version><Level>4</Level><Task>1</Task><Opcode>0</Opcode>"
    "<Keywords>0x8000000000000000</Keywords>"
    "<TimeCreated SystemTime='2020-11-03T15:50:18.664395000Z'/>"
    "<EventRecordID>41</EventRecordID><Correlation/>"
    "<Execution ProcessID='2152' ThreadID='3460'/>"
    "<Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
    "<Computer>win-dc-807.attackrange.local</Computer>"
    "<Security UserID='S-1-5-18'/></System>"
    "<EventData><Data Name='RuleName'>-</Data>"
    "<Data Name='Image'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>"
    "<Data Name='CommandLine'>line1\nline2\nline3</Data>"
    "</EventData></Event>"
)


class TestParserAndNormalizer(unittest.TestCase):
    def test_single_and_multiline_parsing_preserves_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "sample.log"
            log.write_text(f"{SINGLE_LINE_LSASS_XML}\n{MULTILINE_EID1_XML}\n", encoding="utf-8")

            result = parse_xml_log_file(log)
            self.assertEqual(len(result.malformed), 0)
            self.assertEqual(len(result.events), 2)
            self.assertEqual(len(result.single_line_events), 1)
            self.assertEqual(len(result.multiline_events), 1)

            ev10 = result.events[0]
            self.assertEqual(ev10.system.event_id, "10")
            self.assertEqual(ev10.system.provider_name, "Microsoft-Windows-Sysmon")
            self.assertEqual(ev10.system.time_created, "2020-11-03T15:50:18.664395100Z")
            self.assertEqual(ev10.system.event_record_id, "42")
            self.assertEqual(ev10.system.computer, "win-dc-807.attackrange.local")
            self.assertEqual(ev10.system.channel, "Microsoft-Windows-Sysmon/Operational")
            self.assertEqual(ev10.system.security_user_id, "S-1-5-18")
            self.assertEqual(ev10.event_data["RuleName"], "-")
            self.assertEqual(ev10.event_data["EmptyField"], "")
            self.assertEqual(ev10.event_data["GrantedAccess"], "0x1fffff")
            self.assertEqual(ev10.raw_xml, SINGLE_LINE_LSASS_XML)

            ev1 = result.events[1]
            self.assertTrue(ev1.is_multiline)
            self.assertEqual(ev1.start_line, 2)
            self.assertEqual(ev1.end_line, 4)
            self.assertEqual(ev1.event_data["CommandLine"], "line1\nline2\nline3")

    def test_malformed_and_xxe_records_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "bad.log"
            content = "\n".join(
                [
                    "stray garbage line",
                    "<Event><System><EventID>1</EventID>",
                    SINGLE_LINE_LSASS_XML,
                    "<Event><!DOCTYPE foo [<!ENTITY xxe 'boom'>]><System><EventID>1</EventID></System></Event>",
                    "<Event><System><BrokenTag></System></Event>",
                    "<Event><System><EventID>2</EventID>",
                ]
            )
            log.write_text(content + "\n", encoding="utf-8")

            result = parse_xml_log_file(log)
            self.assertEqual(len(result.events), 1)
            self.assertEqual(result.events[0].system.event_id, "10")
            # stray line, unclosed before next Event, DTD/ENTITY, ParseError, unclosed at EOF
            self.assertEqual(len(result.malformed), 5)
            reasons = " | ".join(m.reason for m in result.malformed)
            self.assertIn("outside <Event>", reasons)
            self.assertIn("Unclosed <Event> record before next", reasons)
            self.assertIn("DTD/ENTITY", reasons)
            self.assertIn("XML ParseError", reasons)
            self.assertIn("end of file", reasons)

    def test_nanosecond_sort_and_wazuh_json_mapping(self) -> None:
        ts_a = parse_windows_timestamp_ns("2020-11-03T15:50:18.664395000Z")
        ts_b = parse_windows_timestamp_ns("2020-11-03T15:50:18.664395100Z")
        self.assertIsNotNone(ts_a)
        self.assertIsNotNone(ts_b)
        self.assertEqual(ts_b - ts_a, 100)  # type: ignore[operator]

        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "order.log"
            log.write_text(f"{SINGLE_LINE_LSASS_XML}\n{MULTILINE_EID1_XML}\n", encoding="utf-8")
            events = parse_xml_log_file(log).events
            events.sort(key=chronological_sort_key)
            self.assertEqual([e.system.event_id for e in events], ["1", "10"])

            norm = to_normalized_dict(events[1])
            self.assertEqual(norm["event_data"]["GrantedAccess"], "0x1fffff")
            self.assertIn("raw_xml", norm)

            wazuh_doc = to_wazuh_json(events[1])
            self.assertEqual(wazuh_doc["win"]["system"]["eventID"], "10")
            self.assertEqual(
                wazuh_doc["win"]["system"]["systemTime"],
                "2020-11-03T15:50:18.664395100Z",
            )
            self.assertEqual(
                wazuh_doc["win"]["eventdata"]["targetImage"],
                "C:\\Windows\\system32\\lsass.exe",
            )
            self.assertEqual(wazuh_doc["win"]["eventdata"]["grantedAccess"], "0x1fffff")
            self.assertIn("fingerprint", wazuh_doc["soar_replay"])


class TestStagingAndReplay(unittest.TestCase):
    def test_staging_copy_integrity_and_replay_controls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = tmp_path / "source.log"
            src.write_text(f"{SINGLE_LINE_LSASS_XML}\n{MULTILINE_EID1_XML}\n", encoding="utf-8")
            src_hash_before = sha256_file(src)

            staging = tmp_path / "staging.log"
            dst, dst_hash, _ = create_staging_copy(src, staging)
            self.assertEqual(dst, staging)
            self.assertEqual(src_hash_before, dst_hash)

            with self.assertRaises(ValueError):
                create_staging_copy(src, src)

            out = tmp_path / "replay.jsonl"
            state = tmp_path / "state.json"
            errors = tmp_path / "errors.log"

            # First batch: limit=1, sorted chronologically -> Event ID 1 first.
            r1 = run_replay(
                ReplayConfig(
                    source_path=staging,
                    output_path=out,
                    state_path=state,
                    errors_path=errors,
                    limit=1,
                    sort_chronological=True,
                    output_format="wazuh_json",
                )
            )
            self.assertEqual(r1.records_written, 1)
            self.assertEqual(r1.records_skipped_duplicates, 0)
            first_doc = json.loads(out.read_text(encoding="utf-8").strip())
            self.assertEqual(first_doc["win"]["system"]["eventID"], "1")

            # Resume batch: skips Event ID 1 (already replayed), writes Event ID 10.
            r2 = run_replay(
                ReplayConfig(
                    source_path=staging,
                    output_path=out,
                    state_path=state,
                    errors_path=errors,
                    limit=10,
                    sort_chronological=True,
                    output_format="wazuh_json",
                )
            )
            self.assertEqual(r2.records_skipped_duplicates, 1)
            self.assertEqual(r2.records_written, 1)
            lines = out.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 2)
            self.assertEqual(json.loads(lines[1])["win"]["system"]["eventID"], "10")

            # Re-run without reset: writes 0 duplicates.
            r3 = run_replay(
                ReplayConfig(
                    source_path=staging,
                    output_path=out,
                    state_path=state,
                    errors_path=errors,
                    output_format="wazuh_json",
                )
            )
            self.assertEqual(r3.records_written, 0)
            self.assertEqual(r3.records_skipped_duplicates, 2)

            # Pause event stops replay before writing.
            pause = threading.Event()
            pause.set()
            r_paused = run_replay(
                ReplayConfig(
                    source_path=staging,
                    output_path=tmp_path / "paused.jsonl",
                    state_path=tmp_path / "paused_state.json",
                    errors_path=errors,
                    pause_event=pause,
                )
            )
            self.assertEqual(r_paused.status, "paused")
            self.assertEqual(r_paused.records_written, 0)

            # Verify original source file untouched.
            self.assertEqual(sha256_file(src), src_hash_before)


class TestRealDatasetValidation(unittest.TestCase):
    @unittest.skipUnless(DEFAULT_DATASET_PATH.exists(), "T1003.001 dataset not present")
    def test_full_dataset_invariants(self) -> None:
        summary = validate_dataset(DEFAULT_DATASET_PATH)
        self.assertEqual(summary["total_events"], 7960)
        self.assertEqual(summary["single_line_events"], 7956)
        self.assertEqual(summary["multiline_events"], 4)
        self.assertEqual(summary["malformed_count"], 0)
        self.assertEqual(summary["field_count_mismatches"], 0)
        self.assertEqual(summary["unique_fingerprints"], 7960)
        self.assertEqual(
            summary["lsass_target_summary"]["event_id_10_target_lsass"], 163
        )
        expected_eids = {
            "10": 6909,
            "1": 421,
            "11": 382,
            "22": 100,
            "13": 59,
            "8": 37,
            "3": 31,
            "6": 8,
            "12": 8,
            "4": 2,
            "5": 2,
            "16": 1,
        }
        self.assertEqual(summary["event_id_distribution"], expected_eids)
        self.assertFalse(summary["timestamp_summary"]["is_chronological_in_file"])


if __name__ == "__main__":
    unittest.main()
