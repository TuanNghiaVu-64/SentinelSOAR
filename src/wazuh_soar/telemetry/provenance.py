"""Telemetry provenance helpers strictly separating run, mode, source ref, and fingerprint.

Design rules:
- `run_id`: unique execution instance (`RUN-YYYYMMDD-XXXXXXXX`).
- `source_mode`: `historical_replay` | `synthetic_simulation` (never ambiguous).
- `source_ref_id`: dataset ID (historical) or scenario ID (synthetic).
- `event_fingerprint`: SHA-256 of canonical `win` event content (for dedup & matching;
  NEVER replaces Wazuh Indexer `_index::_id` alert identity!).
- All scalar values placed inside `soar_provenance` are emitted as strings to match
  Wazuh's JSON decoder behavior cleanly without silent type drift.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Optional

SOURCE_MODES = frozenset({"historical_replay", "synthetic_simulation"})


@dataclass(frozen=True)
class ExtractedProvenance:
    """Nullable provenance extracted from an indexed Wazuh alert `_source`."""

    run_id: Optional[str] = None
    source_mode: Optional[str] = None
    source_ref_id: Optional[str] = None
    event_fingerprint: Optional[str] = None


def generate_run_id() -> str:
    """Generate a unique simulation/replay run identifier."""
    date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
    return f"RUN-{date_part}-{uuid.uuid4().hex[:8].upper()}"


def generate_run_hostname(run_id: str) -> str:
    """Derive a deterministic, unique simulated hostname per run.

    Example: `RUN-20261230-A1B2C3D4` -> `sim-win-a1b2c3d4.lab.local`.
    All synthetic events emitted within a single run share this hostname to
    prevent accidental cross-run correlation blending.
    """
    cleaned = run_id.strip()
    if not cleaned:
        raise ValueError("run_id must not be blank")
    suffix = cleaned.rsplit("-", 1)[-1].lower()
    alnum = "".join(ch for ch in suffix if ch.isalnum())[:12]
    if not alnum:
        raise ValueError(f"Cannot derive hostname suffix from run_id={run_id!r}")
    return f"sim-win-{alnum}.lab.local"


def compute_event_fingerprint(win_block: Dict[str, Any]) -> str:
    """Compute SHA-256 over canonical `win` payload (excludes wall-clock `emitted_at`)."""
    canonical = json.dumps(
        win_block,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _clean_non_empty(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return text if text else None


def build_provenance_envelope(
    *,
    run_id: str,
    mode: str,
    source_ref_id: str,
    event_seq: int,
    synthetic: bool,
    fingerprint: str,
    simulated_host: Optional[str] = None,
    emitted_at: Optional[str] = None,
) -> Dict[str, str]:
    """Build a string-typed `soar_provenance` dictionary with consistency checks."""
    r_id = _clean_non_empty(run_id)
    ref_id = _clean_non_empty(source_ref_id)
    fp = _clean_non_empty(fingerprint)
    if not r_id:
        raise ValueError("run_id must not be blank")
    if not ref_id:
        raise ValueError("source_ref_id must not be blank")
    if not fp:
        raise ValueError("fingerprint must not be blank")
    if mode not in SOURCE_MODES:
        raise ValueError(f"Invalid source mode {mode!r}; expected one of {sorted(SOURCE_MODES)}")
    if event_seq < 1:
        raise ValueError("event_seq must be >= 1")
    if mode == "historical_replay" and synthetic:
        raise ValueError("Ambiguous provenance: historical_replay cannot have synthetic=True")
    if mode == "synthetic_simulation" and not synthetic:
        raise ValueError("Ambiguous provenance: synthetic_simulation cannot have synthetic=False")

    env: Dict[str, str] = {
        "run_id": r_id,
        "mode": mode,
        "source_ref_id": ref_id,
        "event_seq": str(event_seq),
        "synthetic": "true" if synthetic else "false",
        "fingerprint": fp,
        "emitted_at": emitted_at or datetime.now(timezone.utc).isoformat(),
    }
    if simulated_host and simulated_host.strip():
        env["simulated_host"] = simulated_host.strip()
    return env


def _get_nested_dict(data: Dict[str, Any], *keys: str) -> Optional[Dict[str, Any]]:
    cur: Any = data
    for key in keys:
        if not isinstance(cur, dict) or key not in cur:
            return None
        cur = cur[key]
    return cur if isinstance(cur, dict) else None


def extract_provenance_from_alert(source: Dict[str, Any]) -> ExtractedProvenance:
    """Safely extract nullable provenance from an indexed Wazuh alert `_source`.

    Precedence & ambiguity safety:
    1. If `data.soar_provenance` exists, validate `mode` and `synthetic` agreement.
       If contradictory/ambiguous, return all `None` rather than guessing.
    2. Else if legacy `data.soar_replay` exists, return `source_mode='historical_replay'`
       and `event_fingerprint`, while leaving `run_id=None` and `source_ref_id=None`
       because legacy replays did not record run IDs.
    3. Else return all `None` (origin cannot be established).
    """
    prov = _get_nested_dict(source, "data", "soar_provenance")
    if prov is not None:
        mode = _clean_non_empty(prov.get("mode"))
        synth_raw = _clean_non_empty(prov.get("synthetic"))
        synth_lower = synth_raw.lower() if synth_raw else None

        if mode not in SOURCE_MODES:
            return ExtractedProvenance()
        if mode == "historical_replay" and synth_lower == "true":
            return ExtractedProvenance()
        if mode == "synthetic_simulation" and synth_lower == "false":
            return ExtractedProvenance()

        # Refuse contradictory presence of legacy replay tag on a synthetic event.
        if mode == "synthetic_simulation" and _get_nested_dict(source, "data", "soar_replay") is not None:
            return ExtractedProvenance()

        return ExtractedProvenance(
            run_id=_clean_non_empty(prov.get("run_id")),
            source_mode=mode,
            source_ref_id=_clean_non_empty(prov.get("source_ref_id")),
            event_fingerprint=_clean_non_empty(prov.get("fingerprint")),
        )

    legacy = _get_nested_dict(source, "data", "soar_replay")
    if legacy is not None:
        return ExtractedProvenance(
            run_id=None,
            source_mode="historical_replay",
            source_ref_id=None,
            event_fingerprint=_clean_non_empty(legacy.get("fingerprint")),
        )

    return ExtractedProvenance()
