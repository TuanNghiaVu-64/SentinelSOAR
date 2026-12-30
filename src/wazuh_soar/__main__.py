"""Command-line interface for Phase 1 parsing, validation, staging, and replay."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .config import (
    DEFAULT_DATASET_PATH,
    DEFAULT_REPLAY_ERRORS,
    DEFAULT_REPLAY_OUTPUT,
    DEFAULT_REPLAY_STATE,
    DEFAULT_STAGING_DATASET_COPY,
)
from .normalizer import is_lsass_target_event, to_normalized_dict
from .parser import parse_xml_log_file
from .replay import ReplayConfig, create_staging_copy, run_replay
from .validator import validate_dataset, write_validation_json


def _cmd_validate(args: argparse.Namespace) -> int:
    summary = validate_dataset(args.dataset)
    if args.json_out:
        out_path = write_validation_json(summary, args.json_out)
        print(f"Wrote validation JSON to: {out_path}")
    print(json.dumps(summary, indent=2))
    return 0 if summary["malformed_count"] == 0 else 1


def _cmd_sample(args: argparse.Namespace) -> int:
    result = parse_xml_log_file(args.dataset)
    samples = []

    if args.include_lsass:
        lsass_events = [
            ev
            for ev in result.events
            if ev.system.event_id == "10" and is_lsass_target_event(ev)
        ]
        # Prefer showing one suspicious non-svchost LSASS access and one svchost baseline.
        suspicious = next(
            (
                ev
                for ev in lsass_events
                if "procdump64.exe" in ev.event_data.get("SourceImage", "").lower()
            ),
            None,
        )
        baseline = next(
            (
                ev
                for ev in lsass_events
                if "svchost.exe" in ev.event_data.get("SourceImage", "").lower()
            ),
            None,
        )
        for ev in (suspicious, baseline):
            if ev is not None:
                samples.append(to_normalized_dict(ev, include_raw_xml=args.raw_xml))

    if args.include_multiline and result.multiline_events:
        samples.append(
            to_normalized_dict(result.multiline_events[0], include_raw_xml=args.raw_xml)
        )

    for ev in result.events:
        if len(samples) >= args.count:
            break
        if all(
            s["source_metadata"]["record_fingerprint"] != ev.record_fingerprint
            for s in samples
        ):
            samples.append(to_normalized_dict(ev, include_raw_xml=args.raw_xml))

    text = json.dumps(samples, indent=2, ensure_ascii=False)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
        print(f"Wrote {len(samples)} sample events to: {out_path}")
    else:
        print(text)
    return 0


def _cmd_stage(args: argparse.Namespace) -> int:
    dst, digest, size = create_staging_copy(args.dataset, args.staging_copy)
    print(
        json.dumps(
            {
                "source_dataset": str(args.dataset),
                "staging_copy": str(dst),
                "size_bytes": size,
                "sha256": digest,
            },
            indent=2,
        )
    )
    return 0


def _cmd_replay(args: argparse.Namespace) -> int:
    staging_copy = Path(args.staging_copy)
    if not staging_copy.exists():
        create_staging_copy(args.dataset, staging_copy)

    event_ids = set(args.event_id) if args.event_id else None
    config = ReplayConfig(
        source_path=staging_copy,
        output_path=Path(args.output),
        state_path=Path(args.state),
        errors_path=Path(args.errors),
        speed=args.speed,
        max_delay_seconds=args.max_delay,
        limit=args.limit,
        offset=args.offset,
        event_ids=event_ids,
        only_lsass_target=args.only_lsass_target,
        sort_chronological=not args.no_sort,
        output_format=args.format,
        include_raw_xml=args.include_raw_xml,
        reset_state=args.reset_state,
    )
    report = run_replay(config)
    print(json.dumps(report.__dict__, indent=2))
    return 0 if report.records_malformed == 0 else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wazuh_soar",
        description="Phase 1 Sysmon XML parser, validator, and staging replay tool.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate XML dataset and report metrics.")
    p_val.add_argument("--dataset", default=str(DEFAULT_DATASET_PATH))
    p_val.add_argument("--json-out", default=None)
    p_val.set_defaults(func=_cmd_validate)

    p_sample = sub.add_parser("sample", help="Export sample normalized parsed events.")
    p_sample.add_argument("--dataset", default=str(DEFAULT_DATASET_PATH))
    p_sample.add_argument("--count", type=int, default=4)
    p_sample.add_argument("--include-lsass", action="store_true")
    p_sample.add_argument("--include-multiline", action="store_true")
    p_sample.add_argument("--raw-xml", action="store_true")
    p_sample.add_argument("--out", default=None)
    p_sample.set_defaults(func=_cmd_sample)

    p_stage = sub.add_parser("stage", help="Create SHA-256 verified staging copy.")
    p_stage.add_argument("--dataset", default=str(DEFAULT_DATASET_PATH))
    p_stage.add_argument("--staging-copy", default=str(DEFAULT_STAGING_DATASET_COPY))
    p_stage.set_defaults(func=_cmd_stage)

    p_rep = sub.add_parser("replay", help="Replay staged events to a separate file.")
    p_rep.add_argument("--dataset", default=str(DEFAULT_DATASET_PATH))
    p_rep.add_argument("--staging-copy", default=str(DEFAULT_STAGING_DATASET_COPY))
    p_rep.add_argument("--output", default=str(DEFAULT_REPLAY_OUTPUT))
    p_rep.add_argument("--state", default=str(DEFAULT_REPLAY_STATE))
    p_rep.add_argument("--errors", default=str(DEFAULT_REPLAY_ERRORS))
    p_rep.add_argument("--speed", type=float, default=0.0)
    p_rep.add_argument("--max-delay", type=float, default=1.0)
    p_rep.add_argument("--limit", type=int, default=None)
    p_rep.add_argument("--offset", type=int, default=0)
    p_rep.add_argument("--event-id", action="append", default=None)
    p_rep.add_argument("--only-lsass-target", action="store_true")
    p_rep.add_argument("--no-sort", action="store_true")
    p_rep.add_argument(
        "--format",
        choices=("wazuh_json", "normalized_json", "xml"),
        default="wazuh_json",
    )
    p_rep.add_argument("--include-raw-xml", action="store_true")
    p_rep.add_argument("--reset-state", action="store_true")
    p_rep.set_defaults(func=_cmd_replay)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
