"""Phase E3 Synthetic Attack Simulation Engine & Scenario Catalog."""

from .generator import generate_scenario_events, validate_simulated_host
from .models import GeneratedEvent, ScenarioDefinition, ScenarioStepSpec, SimulationParameters
from .scenarios import SCENARIO_CATALOG, get_scenario, list_scenarios

__all__ = [
    "SCENARIO_CATALOG",
    "GeneratedEvent",
    "ScenarioDefinition",
    "ScenarioStepSpec",
    "SimulationParameters",
    "generate_scenario_events",
    "get_scenario",
    "list_scenarios",
    "validate_simulated_host",
]
