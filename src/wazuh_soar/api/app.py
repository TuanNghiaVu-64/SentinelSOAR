"""FastAPI application factory for the custom Wazuh-based SOAR backend."""

from __future__ import annotations

from typing import Callable, Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from wazuh_soar.integration.config import IndexerConfig

from .alert_repository import AlertRepository
from .alert_service import AlertService, IndexerClientFactory
from .asset_repository import AssetRepository
from .config import APIConfig, load_api_config
from .database import run_safe_migrations
from .incident_repository import IncidentRepository
from .investigation_repository import InvestigationRepository
from .replay_service import ReplayService
from .response_repository import ResponseRepository
from .run_repository import RunRepository
from .simulation_service import SimulationService
from .routes import alerts, assets, health, incidents, investigation, lab, responses


def create_app(
    config: Optional[APIConfig] = None,
    *,
    indexer_config_loader: Optional[Callable[[], IndexerConfig]] = None,
    indexer_client_factory: Optional[IndexerClientFactory] = None,
) -> FastAPI:
    """Create and configure the Wazuh-Based SOAR FastAPI application."""
    cfg = config if config is not None else load_api_config()

    # Safe, additive migrations only (preserves existing Phase 3 tables & rows).
    run_safe_migrations(cfg.db_path)

    app = FastAPI(
        title="Wazuh-Based SOAR Backend API",
        version="0.7.0-e4",
        description=(
            "Phase 4A–4D & E1–E4 SOAR backend API including alert management, "
            "incidents, explainable correlation, investigation workspace, simulated "
            "asset inventory & response orchestration, historical replay, and "
            "synthetic attack simulation."
        ),
    )

    app.state.config = cfg
    app.state.alert_repository = AlertRepository(cfg.db_path)
    app.state.incident_repository = IncidentRepository(cfg.db_path)
    app.state.investigation_repository = InvestigationRepository(cfg.db_path)
    asset_repo = AssetRepository(cfg.db_path)
    app.state.asset_repository = asset_repo
    app.state.response_repository = ResponseRepository(cfg.db_path)
    run_repo = RunRepository(cfg.db_path)
    app.state.run_repository = run_repo
    app.state.replay_service = ReplayService(
        run_repo,
        ingest_jsonl_path=cfg.ingest_jsonl_path,
        dataset_root=cfg.dataset_root,
    )
    app.state.simulation_service = SimulationService(
        run_repo,
        ingest_jsonl_path=cfg.ingest_jsonl_path,
        asset_repository=asset_repo,
    )
    app.state.alert_service = AlertService(
        cfg,
        indexer_config_loader=indexer_config_loader,
        indexer_client_factory=indexer_client_factory,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "PATCH", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-API-Key"],
    )

    app.include_router(health.router)
    app.include_router(alerts.router)
    app.include_router(incidents.router)
    app.include_router(investigation.router)
    app.include_router(responses.router)
    app.include_router(assets.router)
    app.include_router(lab.router)
    return app
