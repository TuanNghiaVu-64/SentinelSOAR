"""Business-logic layer coordinating alert repository and Wazuh Indexer sync."""

from __future__ import annotations

from typing import Callable, Optional

from wazuh_soar.integration.config import IndexerConfig, load_config
from wazuh_soar.integration.indexer_client import WazuhIndexerClient
from wazuh_soar.integration.models import (
    AlertQueryFilter,
    IndexerAuthError,
    IndexerConnectionError,
    IndexerError,
    IndexerTimeoutError,
    IndexerTLSError,
)
from wazuh_soar.integration.poller import AlertPoller
from wazuh_soar.integration.storage import AlertStore

from .config import APIConfig
from .schemas import AlertSyncRequest, AlertSyncResponse, IndexerHealth

IndexerClientFactory = Callable[[IndexerConfig], object]


class AlertService:
    """Orchestrates controlled alert sync without duplicating Phase 3 logic."""

    def __init__(
        self,
        api_config: APIConfig,
        *,
        indexer_config_loader: Optional[Callable[[], IndexerConfig]] = None,
        indexer_client_factory: Optional[IndexerClientFactory] = None,
    ) -> None:
        self.api_config = api_config
        self._load_indexer_config = indexer_config_loader or (
            lambda: load_config(api_config.env_path)
        )
        self._client_factory: IndexerClientFactory = indexer_client_factory or (
            lambda cfg: WazuhIndexerClient(cfg)
        )

    def check_indexer_health(self) -> IndexerHealth:
        """Safely probe Wazuh Indexer connectivity without exposing secrets."""
        try:
            idx_cfg = self._load_indexer_config()
        except (ValueError, FileNotFoundError) as exc:
            return IndexerHealth(
                status="unconfigured",
                configured=False,
                error=str(exc),
            )

        try:
            client = self._client_factory(idx_cfg)
            info = client.health_check()  # type: ignore[attr-defined]
            return IndexerHealth(
                status="ok",
                configured=True,
                cluster_name=info.get("cluster_name"),
                version=info.get("version", {}).get("number"),
                alert_index=idx_cfg.alert_index,
                tls_verified=True,
            )
        except IndexerAuthError:
            return IndexerHealth(
                status="auth_error",
                configured=True,
                alert_index=idx_cfg.alert_index,
                tls_verified=True,
                error="Authentication failed against Wazuh Indexer.",
            )
        except IndexerTLSError:
            return IndexerHealth(
                status="tls_error",
                configured=True,
                alert_index=idx_cfg.alert_index,
                tls_verified=False,
                error="TLS verification failed against Wazuh Indexer.",
            )
        except (IndexerConnectionError, IndexerTimeoutError):
            return IndexerHealth(
                status="unreachable",
                configured=True,
                alert_index=idx_cfg.alert_index,
                error="Wazuh Indexer is unreachable or timed out.",
            )
        except IndexerError:
            return IndexerHealth(
                status="error",
                configured=True,
                alert_index=idx_cfg.alert_index,
                error="Unexpected Wazuh Indexer API error.",
            )

    def sync_alerts(self, request: AlertSyncRequest) -> AlertSyncResponse:
        """Run one deduplicated, incremental sync reusing Phase 3 AlertPoller."""
        idx_cfg = self._load_indexer_config()
        client = self._client_factory(idx_cfg)

        effective_groups = (
            request.rule_groups
            if request.rule_groups is not None
            else list(self.api_config.default_sync_rule_groups)
        )
        base_filter = AlertQueryFilter(
            rule_ids=request.rule_ids,
            rule_groups=effective_groups if effective_groups else None,
            min_level=request.min_level,
            max_level=request.max_level,
            agent_name=request.agent_name,
            mitre_techniques=request.mitre_techniques,
        )
        checkpoint_name = request.checkpoint_name or idx_cfg.checkpoint_name
        page_size = request.page_size or idx_cfg.page_size
        overlap_seconds = (
            request.overlap_seconds
            if request.overlap_seconds is not None
            else idx_cfg.overlap_seconds
        )

        with AlertStore(self.api_config.db_path) as store:
            poller = AlertPoller(
                client,
                store,
                checkpoint_name=checkpoint_name,
                page_size=page_size,
                overlap_seconds=overlap_seconds,
                base_filter=base_filter,
            )
            poll_result = poller.poll_once()
            total_in_db = store.count_alerts()

        return AlertSyncResponse(
            checkpoint_name=poll_result.checkpoint_name,
            rule_groups_applied=effective_groups,
            window_start=poll_result.window_start,
            window_end=poll_result.window_end,
            pages_fetched=poll_result.pages_fetched,
            fetched_count=poll_result.fetched_count,
            inserted_count=poll_result.inserted_count,
            duplicate_count=poll_result.duplicate_count,
            previous_checkpoint_ts=poll_result.previous_checkpoint_ts,
            new_checkpoint_ts=poll_result.new_checkpoint_ts,
            total_alerts_in_db=total_in_db,
        )
