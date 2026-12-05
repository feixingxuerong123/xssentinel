"""Typed contracts for the agent loop (Stage B).

The loop is deliberately boring: a plan is a list of typed actions, an action
produces one observation, and an observation carries named signals. Nothing
here decides that a finding is real -- that stays in the deterministic
verifier. The planner may propose; the executor only dispatches and records.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "Action",
    "AGENT_SIGNALS",
    "AgentResult",
    "Budget",
    "Observation",
    "Plan",
    "Reflection",
    "Task",
]

#: Closed vocabulary. Free-form strings would make the reflector a collection
#: of string comparisons nobody can enumerate in a test.
AGENT_SIGNALS = (
    "confirmed",       # deterministic verifier produced a finding
    "candidate",       # interesting but not confirmed
    "no_signal",       # the action ran and told us nothing new
    "transport",       # network/DNS/timeout
    "auth_lost",       # session expired or login gate appeared
    "waf",             # blocked / challenged
    "scope",           # target outside engagement scope
    "parser",          # response could not be parsed
    "budget",          # local budget stopped the loop
    "approval",        # waiting for a human decision
)


@dataclass(frozen=True)
class Budget:
    """Hard caps. Every dimension is checked before dispatching an action."""

    max_steps: int = 40
    max_requests: int = 120
    max_seconds: float = 600.0
    max_llm_calls: int = 5
    max_cost_usd: float = 2.0

    def to_dict(self) -> dict:
        return {
            "max_steps": self.max_steps,
            "max_requests": self.max_requests,
            "max_seconds": self.max_seconds,
            "max_llm_calls": self.max_llm_calls,
            "max_cost_usd": self.max_cost_usd,
        }

    @classmethod
    def from_dict(cls, raw: dict | None) -> "Budget":
        raw = raw or {}
        try:
            return cls(
                max_steps=int(raw.get("max_steps", 40)),
                max_requests=int(raw.get("max_requests", 120)),
                max_seconds=float(raw.get("max_seconds", 600)),
                max_llm_calls=int(raw.get("max_llm_calls", 5)),
                max_cost_usd=float(raw.get("max_cost_usd", 2.0)),
            )
        except (TypeError, ValueError) as exc:
            raise ValueError(f"invalid agent budget: {exc}") from exc


@dataclass
class Task:
    """One node in the pentesting task tree (PTT-shaped, but plain)."""

    id: str
    goal: str
    kind: str = "action"
    status: str = "pending"
    parent_id: str | None = None
    result: str | None = None
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "id": self.id, "goal": self.goal, "kind": self.kind,
            "status": self.status, "parent_id": self.parent_id,
            "result": self.result, "created_at": self.created_at,
        }


@dataclass(frozen=True)
class Action:
    """One tool invocation the executor is allowed to make."""

    name: str
    args: dict[str, Any] = field(default_factory=dict)
    risk: str = "active"
    phase: str = "verify"
    rationale: str = ""
    requires_approval: bool = True

    def to_dict(self) -> dict:
        return {
            "name": self.name, "args": dict(self.args), "risk": self.risk,
            "phase": self.phase, "rationale": self.rationale,
            "requires_approval": self.requires_approval,
        }


@dataclass
class Observation:
    """What one action returned, plus machine-readable signals."""

    action_id: str
    tool: str
    ok: bool
    summary: str = ""
    signals: list[str] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    requests: int = 0
    cost_usd: float = 0.0
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "action_id": self.action_id, "tool": self.tool, "ok": self.ok,
            "summary": self.summary, "signals": list(self.signals),
            "data": self.data, "error": self.error, "requests": self.requests,
            "cost_usd": self.cost_usd, "ts": self.ts,
        }


@dataclass
class Plan:
    goal: str
    steps: list[Action]
    rationale: str = ""
    source: str = "rule"

    def to_dict(self) -> dict:
        return {
            "goal": self.goal,
            "steps": [step.to_dict() for step in self.steps],
            "rationale": self.rationale,
            "source": self.source,
        }


@dataclass
class Reflection:
    signal: str
    suggestion: Action | None = None
    reason: str = ""

    def to_dict(self) -> dict:
        return {
            "signal": self.signal,
            "suggestion": self.suggestion.to_dict() if self.suggestion else None,
            "reason": self.reason,
        }


@dataclass
class AgentResult:
    """The outcome of one run, resumable state included."""

    engagement_id: str
    objective: str
    status: str
    completed_steps: int = 0
    requests: int = 0
    elapsed: float = 0.0
    findings: list[dict] = field(default_factory=list)
    summary: str = ""

    def to_dict(self) -> dict:
        return {
            "engagement_id": self.engagement_id,
            "objective": self.objective,
            "status": self.status,
            "completed_steps": self.completed_steps,
            "requests": self.requests,
            "elapsed": self.elapsed,
            "findings": self.findings,
            "summary": self.summary,
        }
