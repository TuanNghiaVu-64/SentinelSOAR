"""CLI for Phase 3 Wazuh Indexer integration (`check`, `poll`, `list`, `export-sample`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .config import load_config
from .indexer_client import WazuhIndexerClient
from .models import AlertQueryFilter
from .poller import AlertPoller
from .storage import AlertStore


def _cmd_check(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.env_file) if args.env_file else None)
    client = WazuhIndexerClient(cfg)
    info = client.health_check()
    safe_info = {
        "cluster_name": info.get("cluster_name"),
        "version": info.get("version", {}).get("number"),
        "distribution": info.get("version", {}).get("distribution"),
        "alert_index": cfg.alert_index,
        "tls_verified": True,
        "tls_server_name": cfg.tls_server_name,
    }
    print(json.dumps(safe_info, indent=2))
    return 0


def _cmd_poll(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.env_file) if args.env_file else None)
    client = WazuhIndexerClient(cfg)
    base_filter = AlertQueryFilter(
        rule_ids=args.rule_id,
        rule_groups=args.rule_group,
        min_level=args.min_level,
        max_level=args.max_level,
        agent_name=args.agent_name,
        mitre_techniques=args.mitre,
    )
    with AlertStore(cfg.db_path) as store:
        poller = AlertPoller(
            client,
            store,
            checkpoint_name=args.checkpoint or cfg.checkpoint_name,
            page_size=args.page_size or cfg.page_size,
            overlap_seconds=(
                args.overlap_seconds
                if args.overlap_seconds is not None
                else cfg.overlap_seconds
            ),
            base_filter=base_filter,
        )
        res = poller.poll_once()
        payload = res.__dict__ | {"total_alerts_in_db": store.count_alerts()}
        print(json.dumps(payload, indent=2))
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.env_file) if args.env_file else None)
    with AlertStore(cfg.db_path) as store:
        alerts = store.list_alerts(limit=args.limit)
        compact = [
            {
                "alert_identity": a["alert_identity"],
                "rule_id": a["rule_id"],
                "rule_level": a["rule_level"],
                "agent_name": a["agent_name"],
                "source_computer": a["source_computer"],
                "event_id": a["event_id"],
                "event_timestamp": a["event_timestamp"],
                "indexed_timestamp": a["indexed_timestamp"],
                "mitre_ids": a["mitre_ids"],
                "first_seen_at": a["first_seen_at"],
                "last_seen_at": a["last_seen_at"],
                "status": a["status"],
            }
            for a in alerts
        ]
        print(json.dumps(compact, indent=2))
    return 0


def _cmd_export_sample(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.env_file) if args.env_file else None)
    with AlertStore(cfg.db_path) as store:
        alerts = store.list_alerts(limit=args.limit)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(alerts, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Exported {len(alerts)} normalized alert(s) to {out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wazuh_soar.integration",
        description="Phase 3 Wazuh Indexer integration, normalization, and polling CLI.",
    )
    parser.add_argument("--env-file", default=None, help="Optional path to .env file")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Verify HTTPS/TLS and auth connectivity.")
    p_check.set_defaults(func=_cmd_check)

    p_poll = sub.add_parser("poll", help="Run one incremental poll cycle into SQLite.")
    p_poll.add_argument("--rule-id", action="append", default=None)
    p_poll.add_argument("--rule-group", action="append", default=None)
    p_poll.add_argument("--min-level", type=int, default=None)
    p_poll.add_argument("--max-level", type=int, default=None)
    p_poll.add_argument("--agent-name", default=None)
    p_poll.add_argument("--mitre", action="append", default=None)
    p_poll.add_argument("--page-size", type=int, default=None)
    p_poll.add_argument("--overlap-seconds", type=int, default=None)
    p_poll.add_argument("--checkpoint", default=None)
    p_poll.set_defaults(func=_cmd_poll)

    p_list = sub.add_parser("list", help="List persisted normalized alerts from SQLite.")
    p_list.add_argument("--limit", type=int, default=20)
    p_list.set_defaults(func=_cmd_list)

    p_exp = sub.add_parser("export-sample", help="Export normalized alerts as JSON.")
    p_exp.add_argument("--limit", type=int, default=10)
    p_exp.add_argument("--out", required=True)
    p_exp.set_defaults(func=_cmd_export_sample)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
