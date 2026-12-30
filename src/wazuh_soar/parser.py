"""Safe streaming XML parser for exported Windows Sysmon Event Logs.

Key design decisions:
- Reassembles multi-line <Event ...>...</Event> blocks instead of assuming one
  event per line. In the T1003.001 dataset, 4 PowerShell Event ID 1 records
  contain embedded newlines inside <Data Name='CommandLine'>.
- Rejects DTD/ENTITY declarations before invoking ElementTree to guard against
  XML entity expansion (XXE / billion-laughs) without external dependencies.
- Reports unclosed blocks, stray non-empty lines, and XML parse errors as
  MalformedRecord objects rather than silently discarding data.
- Preserves raw XML and all named <Data> elements verbatim.
"""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple, Union

from .models import MalformedRecord, ParsedEvent, ParseResult, SystemFields

_EVENT_OPEN_RE = re.compile(r"^<Event(?:\s|>|/>)")
_DTD_ENTITY_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_PREVIEW_LIMIT = 200


def _local_name(tag: str) -> str:
    """Strip XML namespace URI from an ElementTree tag name."""
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _find_child(parent: ET.Element, name: str) -> Optional[ET.Element]:
    for child in parent:
        if _local_name(child.tag) == name:
            return child
    return None


def _child_text(parent: ET.Element, name: str) -> Optional[str]:
    child = _find_child(parent, name)
    if child is None:
        return None
    return "" if child.text is None else child.text


def _preview(text: str) -> str:
    compact = text.replace("\r", "\\r").replace("\n", "\\n")
    if len(compact) <= _PREVIEW_LIMIT:
        return compact
    return compact[:_PREVIEW_LIMIT] + "..."


def _compute_fingerprint(raw_xml: str) -> str:
    """Deterministic SHA-256 fingerprint of the exact raw XML event."""
    return hashlib.sha256(raw_xml.encode("utf-8")).hexdigest()


def parse_event_xml(
    xml_text: str,
    *,
    source_file: str,
    start_line: int,
    end_line: int,
) -> Tuple[Optional[ParsedEvent], Optional[MalformedRecord]]:
    """Parse a single <Event>...</Event> XML block safely."""
    if _DTD_ENTITY_RE.search(xml_text):
        return None, MalformedRecord(
            source_file=source_file,
            start_line=start_line,
            end_line=end_line,
            reason="Rejected XML containing DTD/ENTITY declaration",
            preview=_preview(xml_text),
        )

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        return None, MalformedRecord(
            source_file=source_file,
            start_line=start_line,
            end_line=end_line,
            reason=f"XML ParseError: {exc}",
            preview=_preview(xml_text),
        )

    if _local_name(root.tag) != "Event":
        return None, MalformedRecord(
            source_file=source_file,
            start_line=start_line,
            end_line=end_line,
            reason=f"Unexpected root element <{_local_name(root.tag)}> (expected <Event>)",
            preview=_preview(xml_text),
        )

    sys_el = _find_child(root, "System")
    if sys_el is None:
        return None, MalformedRecord(
            source_file=source_file,
            start_line=start_line,
            end_line=end_line,
            reason="Missing required <System> element",
            preview=_preview(xml_text),
        )

    provider_el = _find_child(sys_el, "Provider")
    time_el = _find_child(sys_el, "TimeCreated")
    corr_el = _find_child(sys_el, "Correlation")
    exec_el = _find_child(sys_el, "Execution")
    sec_el = _find_child(sys_el, "Security")

    system = SystemFields(
        provider_name=provider_el.attrib.get("Name") if provider_el is not None else None,
        provider_guid=provider_el.attrib.get("Guid") if provider_el is not None else None,
        event_id=_child_text(sys_el, "EventID"),
        version=_child_text(sys_el, "Version"),
        level=_child_text(sys_el, "Level"),
        task=_child_text(sys_el, "Task"),
        opcode=_child_text(sys_el, "Opcode"),
        keywords=_child_text(sys_el, "Keywords"),
        time_created=time_el.attrib.get("SystemTime") if time_el is not None else None,
        event_record_id=_child_text(sys_el, "EventRecordID"),
        correlation=dict(corr_el.attrib) if corr_el is not None else {},
        execution_process_id=exec_el.attrib.get("ProcessID") if exec_el is not None else None,
        execution_thread_id=exec_el.attrib.get("ThreadID") if exec_el is not None else None,
        channel=_child_text(sys_el, "Channel"),
        computer=_child_text(sys_el, "Computer"),
        security_user_id=sec_el.attrib.get("UserID") if sec_el is not None else None,
    )

    event_data: Dict[str, str] = {}
    unnamed_data: List[str] = []
    ed_el = _find_child(root, "EventData")
    if ed_el is not None:
        for data_el in ed_el:
            if _local_name(data_el.tag) != "Data":
                continue
            value = "" if data_el.text is None else data_el.text
            name = data_el.attrib.get("Name")
            if name is None:
                unnamed_data.append(value)
            else:
                if name in event_data:
                    # Preserve duplicate keys transparently instead of overwriting silently.
                    event_data[name] = f"{event_data[name]}\n{value}"
                else:
                    event_data[name] = value

    parsed = ParsedEvent(
        system=system,
        event_data=event_data,
        raw_xml=xml_text,
        source_file=source_file,
        start_line=start_line,
        end_line=end_line,
        is_multiline=end_line > start_line,
        record_fingerprint=_compute_fingerprint(xml_text),
        unnamed_data=unnamed_data,
    )
    return parsed, None


def iter_xml_log(
    path: Union[str, Path],
) -> Iterator[Union[ParsedEvent, MalformedRecord]]:
    """Stream-parse an exported Windows XML event log file.

    Yields ParsedEvent or MalformedRecord items in original file order.
    """
    log_path = Path(path)
    source_file = str(log_path)

    in_event = False
    buffer: List[str] = []
    start_line = 0

    with log_path.open("r", encoding="utf-8-sig", errors="replace") as handle:
        for line_no, raw_line in enumerate(handle, start=1):
            line = raw_line.rstrip("\r\n")

            if not in_event:
                if not line.strip():
                    continue

                stripped = line.lstrip()
                if _EVENT_OPEN_RE.match(stripped):
                    if stripped.rstrip().endswith("</Event>"):
                        event, error = parse_event_xml(
                            stripped,
                            source_file=source_file,
                            start_line=line_no,
                            end_line=line_no,
                        )
                        yield event if event is not None else error  # type: ignore[misc]
                    else:
                        in_event = True
                        buffer = [stripped]
                        start_line = line_no
                else:
                    yield MalformedRecord(
                        source_file=source_file,
                        start_line=line_no,
                        end_line=line_no,
                        reason="Non-empty line outside <Event>...</Event> record",
                        preview=_preview(line),
                    )
            else:
                if _EVENT_OPEN_RE.match(line.lstrip()):
                    # Previous <Event> was never closed before the next one began.
                    prev_text = "\n".join(buffer)
                    yield MalformedRecord(
                        source_file=source_file,
                        start_line=start_line,
                        end_line=line_no - 1,
                        reason="Unclosed <Event> record before next <Event> start",
                        preview=_preview(prev_text),
                    )
                    stripped = line.lstrip()
                    if stripped.rstrip().endswith("</Event>"):
                        in_event = False
                        buffer = []
                        event, error = parse_event_xml(
                            stripped,
                            source_file=source_file,
                            start_line=line_no,
                            end_line=line_no,
                        )
                        yield event if event is not None else error  # type: ignore[misc]
                    else:
                        buffer = [stripped]
                        start_line = line_no
                    continue

                buffer.append(line)
                if line.rstrip().endswith("</Event>"):
                    xml_text = "\n".join(buffer)
                    event, error = parse_event_xml(
                        xml_text,
                        source_file=source_file,
                        start_line=start_line,
                        end_line=line_no,
                    )
                    in_event = False
                    buffer = []
                    yield event if event is not None else error  # type: ignore[misc]

    if in_event and buffer:
        yield MalformedRecord(
            source_file=source_file,
            start_line=start_line,
            end_line=start_line + len(buffer) - 1,
            reason="Unclosed <Event> record at end of file",
            preview=_preview("\n".join(buffer)),
        )


def parse_xml_log_file(path: Union[str, Path]) -> ParseResult:
    """Parse an entire XML event log file and return events plus diagnostics."""
    log_path = Path(path)
    result = ParseResult(source_file=str(log_path))

    with log_path.open("r", encoding="utf-8-sig", errors="replace") as handle:
        for raw_line in handle:
            result.total_lines += 1
            if not raw_line.strip():
                result.blank_lines += 1

    for item in iter_xml_log(log_path):
        if isinstance(item, ParsedEvent):
            result.events.append(item)
        else:
            result.malformed.append(item)

    return result
