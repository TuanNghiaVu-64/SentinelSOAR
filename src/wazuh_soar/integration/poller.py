"""Incremental alert poller with overlapping time window and checkpoint recovery."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Optional

from .models import AlertQueryFilter, PollCheckpoint, PollResult
from .normalizer import normalize_indexer_hit
from .query import iter_alert_pages
from .storage import AlertStore


def _parse_iso_utc(ts: str) -> datetime:
    normalized = ts.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _format_iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class AlertPoller:
    """Retrieves, normalizes, deduplicates, and stores alerts incrementally."""

    def __init__(
        self,
        client: object,
        store: AlertStore,
        *,
        checkpoint_name: str = "default_alerts_poller",
        page_size: int = 100,
        overlap_seconds: int = 300,
        base_filter: Optional[AlertQueryFilter] = None,
        index_pattern: Optional[str] = None,
    ) -> None:
        self.client = client
        self.store = store
        self.checkpoint_name = checkpoint_name
        self.page_size = page_size
        self.overlap_seconds = overlap_seconds
        self.base_filter = base_filter
        self.index_pattern = index_pattern

    def poll_once(self, *, time_to: Optional[str] = None) -> PollResult:
        """Execute one incremental polling cycle with overlapping window recovery."""
        checkpoint = self.store.get_checkpoint(self.checkpoint_name)
        prev_ts = checkpoint.last_timestamp if checkpoint else None

        window_start: Optional[str] = None
        if prev_ts:
            start_dt = _parse_iso_utc(prev_ts) - timedelta(seconds=self.overlap_seconds)
            window_start = _format_iso_utc(start_dt)
        elif self.base_filter and self.base_filter.time_from:
            window_start = self.base_filter.time_from

        window_end = time_to or (self.base_filter.time_to if self.base_filter else None)

        effective_filter = (
            replace(self.base_filter, time_from=window_start, time_to=window_end)
            if self.base_filter
            else AlertQueryFilter(time_from=window_start, time_to=window_end)
        )

        result = PollResult(
            checkpoint_name=self.checkpoint_name,
            window_start=window_start,
            window_end=window_end,
            previous_checkpoint_ts=prev_ts,
            new_checkpoint_ts=prev_ts,
        )

        max_ts_str = prev_ts
        max_ts_dt = _parse_iso_utc(prev_ts) if prev_ts else None
        max_doc_id = checkpoint.last_doc_id if checkpoint else None
        max_index = checkpoint.last_index_name if checkpoint else None

        for page in iter_alert_pages(
            self.client,
            effective_filter,
            page_size=self.page_size,
            index_pattern=self.index_pattern,
        ):
            normalized_batch = [normalize_indexer_hit(hit) for hit in page]
            inserted, duplicates = self.store.upsert_alerts_batch(normalized_batch)
            result.pages_fetched += 1
            result.fetched_count += len(normalized_batch)
            result.inserted_count += inserted
            result.duplicate_count += duplicates

            for alert in normalized_batch:
                candidate_ts = alert.indexed_timestamp or alert.ingestion_timestamp
                if not candidate_ts:
                    continue
                candidate_dt = _parse_iso_utc(candidate_ts)
                if max_ts_dt is None or candidate_dt > max_ts_dt:
                    max_ts_dt = candidate_dt
                    max_ts_str = candidate_ts
                    max_doc_id = alert.doc_id
                    max_index = alert.index_name

        # Advance checkpoint ONLY after all pages are safely committed.
        new_checkpoint = PollCheckpoint(
            checkpoint_name=self.checkpoint_name,
            last_timestamp=max_ts_str,
            last_doc_id=max_doc_id,
            last_index_name=max_index,
            overlap_seconds=self.overlap_seconds,
            total_polls=(checkpoint.total_polls + 1) if checkpoint else 1,
            last_poll_at=_format_iso_utc(datetime.now(timezone.utc)),
        )
        self.store.save_checkpoint(new_checkpoint)
        result.new_checkpoint_ts = max_ts_str
        return result
