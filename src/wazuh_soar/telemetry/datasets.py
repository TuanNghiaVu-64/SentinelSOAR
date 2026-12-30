"""Read-only discovery metadata for historical datasets in `attack_data`.

Strictly never modifies or copies original dataset files. Flags non-Sysmon XML
files explicitly as unsupported by the current parser & custom Wazuh rules.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Union

DEFAULT_T1003_DIR = Path(
    os.getenv(
        "SOAR_DATASET_ROOT",
        r"C:\Projects\attack_data\datasets\attack_techniques\T1003.001\atomic_red_team",
    )
)

_SYSMON_XML_DATASETS: Dict[str, tuple[str, str]] = {
    "windows-sysmon.log": (
        "t1003_001_windows_sysmon",
        "T1003.001 Atomic Red Team — Windows Sysmon (7,960 events)",
    ),
    "windows-sysmon_creddump.log": (
        "t1003_001_windows_sysmon_creddump",
        "T1003.001 Atomic Red Team — Windows Sysmon CredDump subset",
    ),
    "createdump_windows-sysmon.log": (
        "t1003_001_createdump_sysmon",
        "T1003.001 Atomic Red Team — CreateDump Windows Sysmon",
    ),
}


@dataclass(frozen=True)
class DatasetEntry:
    dataset_id: str
    filename: str
    path: str
    size_bytes: int
    format: str
    supported: bool
    display_name: str
    unsupported_reason: Optional[str] = None


def discover_t1003_datasets(
    root_dir: Union[str, Path] = DEFAULT_T1003_DIR,
) -> List[DatasetEntry]:
    """Enumerate files in the T1003.001 dataset folder without modifying them."""
    base = Path(root_dir)
    if not base.exists() or not base.is_dir():
        return []

    entries: List[DatasetEntry] = []
    for item in sorted(base.iterdir(), key=lambda p: p.name.lower()):
        if not item.is_file():
            continue
        size = item.stat().st_size
        if item.name in _SYSMON_XML_DATASETS:
            ds_id, label = _SYSMON_XML_DATASETS[item.name]
            entries.append(
                DatasetEntry(
                    dataset_id=ds_id,
                    filename=item.name,
                    path=str(item),
                    size_bytes=size,
                    format="sysmon_xml",
                    supported=True,
                    display_name=label,
                )
            )
        else:
            entries.append(
                DatasetEntry(
                    dataset_id=f"unsupported_{item.stem.lower()}",
                    filename=item.name,
                    path=str(item),
                    size_bytes=size,
                    format="other",
                    supported=False,
                    display_name=item.name,
                    unsupported_reason=(
                        "Not a Sysmon XML event log; incompatible with current parser and custom rules 100100–100142."
                    ),
                )
            )
    return entries
