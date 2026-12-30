"""Data models for parsed Windows Sysmon XML events and parser diagnostics."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass(frozen=True)
class SystemFields:
    """Normalized representation of the Windows Event <System> section.

    Original string values are preserved verbatim without reformatting timestamps
    or inventing values for absent fields.
    """

    provider_name: Optional[str] = None
    provider_guid: Optional[str] = None
    event_id: Optional[str] = None
    version: Optional[str] = None
    level: Optional[str] = None
    task: Optional[str] = None
    opcode: Optional[str] = None
    keywords: Optional[str] = None
    time_created: Optional[str] = None
    event_record_id: Optional[str] = None
    correlation: Dict[str, str] = field(default_factory=dict)
    execution_process_id: Optional[str] = None
    execution_thread_id: Optional[str] = None
    channel: Optional[str] = None
    computer: Optional[str] = None
    security_user_id: Optional[str] = None


@dataclass(frozen=True)
class ParsedEvent:
    """Complete parsed event with original XML and source-location metadata."""

    system: SystemFields
    event_data: Dict[str, str]
    raw_xml: str
    source_file: str
    start_line: int
    end_line: int
    is_multiline: bool
    record_fingerprint: str
    unnamed_data: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class MalformedRecord:
    """Diagnostic record captured whenever input lines cannot be parsed safely."""

    source_file: str
    start_line: int
    end_line: int
    reason: str
    preview: str


@dataclass
class ParseResult:
    """Aggregate result returned by parsing a log file."""

    source_file: str
    total_lines: int = 0
    blank_lines: int = 0
    events: List[ParsedEvent] = field(default_factory=list)
    malformed: List[MalformedRecord] = field(default_factory=list)

    @property
    def multiline_events(self) -> List[ParsedEvent]:
        return [ev for ev in self.events if ev.is_multiline]

    @property
    def single_line_events(self) -> List[ParsedEvent]:
        return [ev for ev in self.events if not ev.is_multiline]
