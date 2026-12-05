"""Autonomous agent loop (Stage B).

The loop is deliberately thin: a planner proposes typed actions, an executor
dispatches them through a tool runner, and every observation is judged by the
existing deterministic engine. No model call can create a finding.
"""
from __future__ import annotations

from .contracts import (
    AGENT_SIGNALS,
    Action,
    AgentResult,
    Budget,
    Observation,
    Plan,
    Reflection,
    Task,
)
from .executor import Executor
from .memory import AgentMemory
from .planner import LLMPlanner, Planner, RulePlanner
from .reflector import Reflector
from .runner import LocalToolRunner, ScriptedRunner, ToolRunner, build_local_handlers

__all__ = [
    "AGENT_SIGNALS", "Action", "AgentMemory", "AgentResult", "Budget",
    "Executor", "LLMPlanner", "LocalToolRunner", "Observation", "Plan",
    "Planner", "Reflection", "Reflector", "RulePlanner", "ScriptedRunner", "Task",
    "ToolRunner", "build_local_handlers",
]
