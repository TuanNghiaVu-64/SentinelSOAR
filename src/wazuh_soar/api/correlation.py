"""Explainable, deterministic alert correlation engine (Phase 4B).

Design principles:
- Transparent rule-based scoring — NO black-box ML or opaque heuristics.
- NEVER correlates two alerts solely because they share a severity level.
- Uses `eventdata.user` (NOT `System.Security.UserID=S-1-5-18`, which is the
  Sysmon service account on Windows, not the actor account).
- Produces **suggestions for analyst review only**; never automatically
  creates or confirms an attack/incident.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .database import open_connection
from .incident_schemas import (
    CorrelationEvidence,
    CorrelationPairExplanation,
    CorrelationSuggestion,
)


@dataclass(frozen=True)
class AlertFeatures:
    """Correlation features extracted cleanly from a persisted alert + raw_json."""

    alert_identity: str
    rule_id: Optional[str]
    rule_level: int
    source_computer: Optional[str]
    event_id: Optional[str]
    event_record_id: Optional[str]
    event_timestamp: Optional[str]
    event_ts_epoch: Optional[float]
    user_account: Optional[str]
    source_image: Optional[str]
    target_image: Optional[str]
    source_process_guid: Optional[str]
    target_process_guid: Optional[str]
    mitre_ids: Set[str]
    is_lsass_target: bool
    is_dump_file: bool


def _parse_ts_seconds(ts: Optional[str]) -> Optional[float]:
    if not ts:
        return None
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    if "." in cleaned:
        head, tail = cleaned.split(".", 1)
        tz_idx = max(tail.find("+"), tail.find("-"))
        if tz_idx != -1:
            frac, tz = tail[:tz_idx], tail[tz_idx:]
            cleaned = f"{head}.{frac[:6]}{tz}"
        else:
            cleaned = f"{head}.{tail[:6]}"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _clean_opt(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text == "-":
        return None
    return text


def _extract_features(row: Any) -> AlertFeatures:
    raw = json.loads(row["raw_json"]) if row["raw_json"] else {}
    ed = raw.get("data", {}).get("win", {}).get("eventdata", {})

    event_id = _clean_opt(row["event_id"])
    source_image = _clean_opt(row["source_image"]) or _clean_opt(ed.get("image"))
    target_image = _clean_opt(row["target_image"]) or _clean_opt(ed.get("targetFilename"))

    # Use ONLY eventdata.user — deliberately ignore System.Security.UserID (always S-1-5-18 for Sysmon service).
    user_account = _clean_opt(ed.get("user"))

    source_guid = (
        _clean_opt(ed.get("sourceProcessGUID"))
        or _clean_opt(ed.get("sourceProcessGuid"))
        or _clean_opt(ed.get("processGuid"))
    )
    target_guid = _clean_opt(ed.get("targetProcessGUID")) or _clean_opt(
        ed.get("targetProcessGuid")
    )

    mitre_raw = json.loads(row["mitre_ids_json"]) if row["mitre_ids_json"] else []
    mitre_ids = {str(m) for m in mitre_raw if m}

    tgt_lower = (target_image or "").lower()
    is_lsass_target = "lsass.exe" in tgt_lower
    is_dump_file = event_id == "11" and tgt_lower.endswith(".dmp")

    return AlertFeatures(
        alert_identity=row["alert_identity"],
        rule_id=_clean_opt(row["rule_id"]),
        rule_level=int(row["rule_level"] or 0),
        source_computer=_clean_opt(row["source_computer"]),
        event_id=event_id,
        event_record_id=_clean_opt(row["event_record_id"]),
        event_timestamp=_clean_opt(row["event_timestamp"]),
        event_ts_epoch=_parse_ts_seconds(row["event_timestamp"]),
        user_account=user_account,
        source_image=source_image,
        target_image=target_image,
        source_process_guid=source_guid,
        target_process_guid=target_guid,
        mitre_ids=mitre_ids,
        is_lsass_target=is_lsass_target,
        is_dump_file=is_dump_file,
    )


def _norm_path(path: Optional[str]) -> Optional[str]:
    return path.lower() if path else None


def evaluate_pair(
    a: AlertFeatures,
    b: AlertFeatures,
    *,
    time_window_seconds: int,
) -> Optional[CorrelationPairExplanation]:
    """Score and explain whether two alerts are meaningfully related.

    Returns None when alerts do not share the same source host, exceed the
    configured time window, or have zero strong non-severity signals.
    """
    # Criterion 1 (gate): Must originate from the SAME original source computer.
    if not a.source_computer or not b.source_computer:
        return None
    if a.source_computer.lower() != b.source_computer.lower():
        return None

    # Criterion 5 (gate): Must occur within the configured event-time window.
    time_delta: Optional[float] = None
    if a.event_ts_epoch is not None and b.event_ts_epoch is not None:
        time_delta = round(abs(a.event_ts_epoch - b.event_ts_epoch), 3)
        if time_delta > time_window_seconds:
            return None

    evidence: List[CorrelationEvidence] = []

    # Criterion 3a: Exact same actor ProcessGUID (strongest process link).
    if (
        a.source_process_guid
        and b.source_process_guid
        and a.source_process_guid.lower() == b.source_process_guid.lower()
    ):
        evidence.append(
            CorrelationEvidence(
                criterion="same_process_guid",
                weight=4,
                detail=f"Both alerts share sourceProcessGuid {a.source_process_guid}.",
            )
        )
    # Criterion 3b: Same source executable path (when GUIDs differ or represent repeated runs).
    elif (
        _norm_path(a.source_image)
        and _norm_path(a.source_image) == _norm_path(b.source_image)
        and not (
            # Avoid weak pairing of unrelated generic shells solely on cmd.exe/powershell.exe.
            (a.source_image or "").lower().endswith(("\\cmd.exe", "\\powershell.exe"))
        )
    ):
        evidence.append(
            CorrelationEvidence(
                criterion="same_source_image",
                weight=2,
                detail=f"Both alerts originate from process {a.source_image}.",
            )
        )

    # Criterion 6: Related credential-dumping event chain (e.g., LSASS access + .dmp file).
    lsass_and_dump = (a.is_lsass_target and b.is_dump_file) or (
        b.is_lsass_target and a.is_dump_file
    )
    if lsass_and_dump:
        evidence.append(
            CorrelationEvidence(
                criterion="lsass_access_and_dump_file_chain",
                weight=4,
                detail="Pairs LSASS memory access/injection with a .dmp file creation event.",
            )
        )

    eids = {a.event_id, b.event_id}
    if eids == {"1", "10"} and (a.is_lsass_target or b.is_lsass_target):
        evidence.append(
            CorrelationEvidence(
                criterion="process_create_and_lsass_access_chain",
                weight=2,
                detail="Pairs suspicious Event ID 1 process creation with Event ID 10 LSASS access.",
            )
        )
    elif eids == {"1", "8"} and (a.is_lsass_target or b.is_lsass_target):
        evidence.append(
            CorrelationEvidence(
                criterion="process_create_and_lsass_injection_chain",
                weight=2,
                detail="Pairs suspicious Event ID 1 process creation with Event ID 8 LSASS remote thread.",
            )
        )
    elif eids == {"1", "11"} and (a.is_dump_file or b.is_dump_file):
        evidence.append(
            CorrelationEvidence(
                criterion="process_create_and_dump_file_chain",
                weight=2,
                detail="Pairs Event ID 1 process creation with Event ID 11 memory dump file creation.",
            )
        )

    # Criterion 2: Same real actor user account (eventdata.user, never Sysmon's S-1-5-18).
    if a.user_account and b.user_account and a.user_account.lower() == b.user_account.lower():
        evidence.append(
            CorrelationEvidence(
                criterion="same_user_account",
                weight=2,
                detail=f"Both events ran under actor user {a.user_account}.",
            )
        )

    # Criterion 4: Shared MITRE ATT&CK technique IDs.
    shared_mitre = sorted(a.mitre_ids.intersection(b.mitre_ids))
    if shared_mitre:
        evidence.append(
            CorrelationEvidence(
                criterion="same_mitre_technique",
                weight=2,
                detail=f"Both alerts map to MITRE technique(s): {', '.join(shared_mitre)}.",
            )
        )

    # Require at least one concrete non-host, non-severity signal!
    if not evidence:
        return None

    # Add host + time context once a meaningful signal exists.
    evidence.insert(
        0,
        CorrelationEvidence(
            criterion="same_source_computer",
            weight=1,
            detail=f"Both alerts occurred on {a.source_computer}.",
        ),
    )
    if time_delta is not None:
        evidence.append(
            CorrelationEvidence(
                criterion="within_time_window",
                weight=1,
                detail=f"Events occurred {time_delta:.3f}s apart (window={time_window_seconds}s).",
            )
        )

    score = sum(item.weight for item in evidence)
    return CorrelationPairExplanation(
        alert_a=a.alert_identity,
        alert_b=b.alert_identity,
        score=score,
        time_delta_seconds=time_delta,
        evidence=evidence,
    )


def _suggestion_id(alert_ids: List[str]) -> str:
    digest = hashlib.sha256("|".join(sorted(alert_ids)).encode("utf-8")).hexdigest()[:10]
    return f"CORR-{digest.upper()}"


def correlate_alerts(
    features: List[AlertFeatures],
    *,
    time_window_seconds: int = 300,
    min_score: int = 5,
) -> List[CorrelationSuggestion]:
    """Cluster related alerts using connected components over qualifying edges.

    Deterministic and explainable: every cluster carries the exact pairwise
    evidence justifying why its alerts were grouped.
    """
    n = len(features)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(x: int, y: int) -> None:
        rx, ry = find(x), find(y)
        if rx != ry:
            parent[ry] = rx

    qualifying_edges: List[Tuple[int, int, CorrelationPairExplanation]] = []
    for i in range(n):
        for j in range(i + 1, n):
            pair = evaluate_pair(features[i], features[j], time_window_seconds=time_window_seconds)
            if pair is not None and pair.score >= min_score:
                union(i, j)
                qualifying_edges.append((i, j, pair))

    clusters: Dict[int, List[int]] = {}
    for i in range(n):
        clusters.setdefault(find(i), []).append(i)

    suggestions: List[CorrelationSuggestion] = []
    for root_idx, member_indices in clusters.items():
        if len(member_indices) < 2:
            continue

        member_set = set(member_indices)
        member_feats = sorted(
            (features[i] for i in member_indices),
            key=lambda f: (f.event_timestamp or "", f.alert_identity),
        )
        pair_evidence = [
            edge[2]
            for edge in qualifying_edges
            if edge[0] in member_set and edge[1] in member_set
        ]
        criteria = sorted({ev.criterion for p in pair_evidence for ev in p.evidence})
        mitre_all = sorted({m for f in member_feats for m in f.mitre_ids})
        timestamps = [f.event_timestamp for f in member_feats if f.event_timestamp]
        comp = member_feats[0].source_computer

        if mitre_all:
            title = f"Correlated {', '.join(mitre_all)} activity on {comp} ({len(member_feats)} alerts)"
        else:
            title = f"Correlated alert activity on {comp} ({len(member_feats)} alerts)"

        explanation = (
            f"Grouped {len(member_feats)} alerts on {comp} within a {time_window_seconds}s window "
            f"using criteria: {', '.join(criteria)}. Analyst review is required before creating "
            "or confirming an incident."
        )

        suggestions.append(
            CorrelationSuggestion(
                suggestion_id=_suggestion_id([f.alert_identity for f in member_feats]),
                suggested_title=title,
                source_computer=comp,
                event_time_start=min(timestamps) if timestamps else None,
                event_time_end=max(timestamps) if timestamps else None,
                mitre_ids=mitre_all,
                alert_ids=[f.alert_identity for f in member_feats],
                matched_criteria=criteria,
                explanation=explanation,
                pair_evidence=pair_evidence,
                auto_created_incident=False,
                analyst_review_required=True,
            )
        )

    suggestions.sort(key=lambda s: (s.source_computer or "", s.event_time_start or ""))
    return suggestions


def suggest_correlations_from_db(
    db_path: Union[str, Path],
    *,
    time_window_seconds: int = 300,
    min_score: int = 5,
    include_low_severity: bool = False,
    alert_ids: Optional[List[str]] = None,
) -> Tuple[int, List[CorrelationSuggestion]]:
    """Load stored alerts from SQLite and return explainable correlation suggestions."""
    clauses: List[str] = []
    params: List[Any] = []

    if not include_low_severity:
        clauses.append("rule_level >= 7")
    if alert_ids:
        placeholders = ",".join("?" for _ in alert_ids)
        clauses.append(f"alert_identity IN ({placeholders})")
        params.extend(alert_ids)

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    conn = open_connection(db_path)
    try:
        rows = conn.execute(
            f"""
            SELECT alert_identity, rule_id, rule_level, mitre_ids_json,
                   source_computer, event_id, event_record_id, event_timestamp,
                   source_image, target_image, raw_json
            FROM alerts
            {where_sql}
            ORDER BY event_timestamp ASC, alert_identity ASC
            """,
            params,
        ).fetchall()
    finally:
        conn.close()

    features = [_extract_features(r) for r in rows]
    suggestions = correlate_alerts(
        features,
        time_window_seconds=time_window_seconds,
        min_score=min_score,
    )
    return len(features), suggestions
