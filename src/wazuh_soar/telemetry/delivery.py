"""Cross-process and thread-safe JSONL telemetry delivery service (Option A).

Appends single-line UTF-8 JSON events to the existing Wazuh-monitored file
(`ingest/sysmon_replay.jsonl` by default) using:
1. An in-process `threading.Lock` per resolved target path.
2. A real OS cross-process advisory/byte-range file lock (`msvcrt.locking` on
   Windows, `fcntl.flock` on POSIX) on a sibling `<target>.lock` file.
3. `flush()` + `os.fsync()` before releasing the lock.
4. Truncation rollback on partial write failure so a half-written JSON line is
   never left behind in the monitored Wazuh ingestion file.
"""

from __future__ import annotations

import json
import os
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, Optional, Set, Union

from .provenance import SOURCE_MODES

if os.name == "nt":
    import msvcrt
else:  # pragma: no cover - POSIX fallback
    import fcntl


class DeliveryError(RuntimeError):
    """Raised when telemetry cannot be serialized, locked, or safely appended."""


@dataclass(frozen=True)
class DeliveryResult:
    """Outcome for one telemetry delivery attempt."""

    status: str  # delivered | skipped_duplicate | failed
    bytes_written: int = 0
    error: Optional[str] = None
    event_fingerprint: Optional[str] = None


_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: Dict[Path, threading.Lock] = {}


def _get_thread_lock(target: Path) -> threading.Lock:
    resolved = target.resolve()
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(resolved)
        if lock is None:
            lock = threading.Lock()
            _THREAD_LOCKS[resolved] = lock
        return lock


@contextmanager
def _acquire_cross_process_lock(
    lock_path: Path,
    *,
    timeout_seconds: float = 15.0,
) -> Iterator[None]:
    """Acquire an OS-level lock on `lock_path` with bounded retry."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR)
    locked = False
    deadline = time.monotonic() + timeout_seconds
    try:
        # Ensure at least 1 byte exists for Windows byte-range locking.
        if os.fstat(fd).st_size == 0:
            os.write(fd, b"\0")
        while True:
            try:
                if os.name == "nt":
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:  # pragma: no cover
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise DeliveryError(
                        f"Timed out waiting for telemetry lock on {lock_path.name}"
                    )
                time.sleep(0.01)
        yield
    finally:
        if locked:
            try:
                if os.name == "nt":
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:  # pragma: no cover
                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


def _validate_document(doc: Dict[str, Any]) -> Optional[str]:
    """Validate Sysmon shape and ensure non-ambiguous provenance."""
    if not isinstance(doc, dict):
        raise DeliveryError("Telemetry document must be a JSON object.")
    win = doc.get("win")
    if not isinstance(win, dict):
        raise DeliveryError("Telemetry document is missing required 'win' object.")
    if not isinstance(win.get("system"), dict) or not isinstance(win.get("eventdata"), dict):
        raise DeliveryError("Telemetry document 'win' must contain 'system' and 'eventdata'.")

    prov = doc.get("soar_provenance")
    has_replay = "soar_replay" in doc and doc["soar_replay"] is not None
    fp: Optional[str] = None
    if prov is not None:
        if not isinstance(prov, dict):
            raise DeliveryError("'soar_provenance' must be a JSON object.")
        mode = prov.get("mode")
        if mode not in SOURCE_MODES:
            raise DeliveryError(f"Invalid soar_provenance.mode: {mode!r}")
        synth = str(prov.get("synthetic", "")).lower()
        if mode == "historical_replay" and synth != "false":
            raise DeliveryError("historical_replay requires soar_provenance.synthetic='false'.")
        if mode == "synthetic_simulation" and synth != "true":
            raise DeliveryError("synthetic_simulation requires soar_provenance.synthetic='true'.")
        if mode == "synthetic_simulation" and has_replay:
            raise DeliveryError(
                "Ambiguous telemetry: synthetic_simulation must not carry legacy 'soar_replay'."
            )
        fp_val = prov.get("fingerprint")
        fp = str(fp_val).strip() if fp_val else None
    elif has_replay and isinstance(doc["soar_replay"], dict):
        fp_val = doc["soar_replay"].get("fingerprint")
        fp = str(fp_val).strip() if fp_val else None
    return fp


def _serialize_jsonl_line(doc: Dict[str, Any]) -> bytes:
    """Serialize one document strictly as a single newline-terminated UTF-8 line."""
    text = json.dumps(doc, ensure_ascii=False, separators=(",", ":"))
    if "\n" in text or "\r" in text:
        raise DeliveryError("Serialized telemetry unexpectedly contains raw newline characters.")
    return (text + "\n").encode("utf-8")


class TelemetryDeliveryService:
    """Safe, serialized Option A writer into a Wazuh-monitored JSONL file."""

    def __init__(
        self,
        target_path: Union[str, Path],
        *,
        lock_timeout_seconds: float = 15.0,
        writer_hook: Optional[Callable[[Any, bytes], int]] = None,
    ) -> None:
        self.target_path = Path(target_path)
        self.lock_path = self.target_path.with_name(f"{self.target_path.name}.lock")
        self.lock_timeout_seconds = lock_timeout_seconds
        # Optional test hook to deterministically simulate partial/failed writes.
        self._writer_hook = writer_hook

    def deliver_event(
        self,
        doc: Dict[str, Any],
        *,
        seen_fingerprints: Optional[Set[str]] = None,
    ) -> DeliveryResult:
        """Append one validated JSONL event atomically under thread + OS file locks."""
        fp = _validate_document(doc)
        if fp and seen_fingerprints is not None and fp in seen_fingerprints:
            return DeliveryResult(status="skipped_duplicate", event_fingerprint=fp)

        line_bytes = _serialize_jsonl_line(doc)
        thread_lock = _get_thread_lock(self.target_path)

        with thread_lock:
            with _acquire_cross_process_lock(
                self.lock_path, timeout_seconds=self.lock_timeout_seconds
            ):
                self.target_path.parent.mkdir(parents=True, exist_ok=True)
                pre_size = 0
                if self.target_path.exists():
                    pre_size = self.target_path.stat().st_size
                    if pre_size > 0:
                        with self.target_path.open("rb") as check_fh:
                            check_fh.seek(pre_size - 1)
                            last_byte = check_fh.read(1)
                        if last_byte != b"\n":
                            return DeliveryResult(
                                status="failed",
                                bytes_written=0,
                                error=(
                                    "Target JSONL file ends with an incomplete/unterminated line; "
                                    "refusing to append to avoid corrupting Wazuh ingestion."
                                ),
                                event_fingerprint=fp,
                            )

                with self.target_path.open("ab+") as handle:
                    try:
                        if self._writer_hook is not None:
                            written = self._writer_hook(handle, line_bytes)
                        else:
                            written = handle.write(line_bytes)
                        if written != len(line_bytes):
                            raise OSError(
                                f"Partial write detected ({written}/{len(line_bytes)} bytes)"
                            )
                        handle.flush()
                        os.fsync(handle.fileno())
                    except OSError as exc:
                        # Roll back partial bytes so Wazuh never reads a truncated JSON line.
                        try:
                            handle.flush()
                            handle.seek(pre_size)
                            handle.truncate(pre_size)
                            handle.flush()
                            os.fsync(handle.fileno())
                        except OSError:
                            pass
                        return DeliveryResult(
                            status="failed",
                            bytes_written=0,
                            error=f"Write failed and rolled back: {exc}",
                            event_fingerprint=fp,
                        )

        if fp and seen_fingerprints is not None:
            seen_fingerprints.add(fp)
        return DeliveryResult(
            status="delivered",
            bytes_written=len(line_bytes),
            event_fingerprint=fp,
        )
