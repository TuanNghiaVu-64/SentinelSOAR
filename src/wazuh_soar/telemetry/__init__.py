"""Phase E1 shared telemetry provenance, locking delivery, and dataset discovery."""

from .datasets import DatasetEntry, discover_t1003_datasets
from .delivery import DeliveryError, DeliveryResult, TelemetryDeliveryService
from .provenance import (
    SOURCE_MODES,
    ExtractedProvenance,
    build_provenance_envelope,
    compute_event_fingerprint,
    extract_provenance_from_alert,
    generate_run_hostname,
    generate_run_id,
)

__all__ = [
    "SOURCE_MODES",
    "DatasetEntry",
    "DeliveryError",
    "DeliveryResult",
    "ExtractedProvenance",
    "TelemetryDeliveryService",
    "build_provenance_envelope",
    "compute_event_fingerprint",
    "discover_t1003_datasets",
    "extract_provenance_from_alert",
    "generate_run_hostname",
    "generate_run_id",
]
