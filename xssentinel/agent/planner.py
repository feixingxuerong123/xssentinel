"""Planners for the agent loop (Stage B).

Two implementations, one rule:

* :class:`RulePlanner` is deterministic and always available. It produces a
  cheap-first playbook: discover -> profile -> scan -> report.
* :class:`LLMPlanner` may *reorder or replace* actions, but it never writes a
  finding and never bypasses the tool catalogue. Unknown tool names are
  dropped; a malformed proposal falls back to the rule plan.

This is the same division of labour as ``llm_propose.py``: the model proposes,
the engine disposes.
"""
from __future__ import annotations

import json
import re
from typing import Any, Callable

from .contracts import Action, Plan

__all__ = ["LLMPlanner", "Planner", "RulePlanner", "build_prompt"]

_PHASES = {
    "xssentinel_discover": "discovery",
    "xssentinel_profile": "discovery",
    "xssentinel_param_mine": "discovery",
    "xssentinel_csp_analyze": "discovery",
    "xssentinel_scan": "scan",
    "xssentinel_scan_async": "scan",
    "xssentinel_scan_status": "status",
    "xssentinel_verify": "verify",
    "xssentinel_propose": "verify",
    "agent.report": "report",
}

#: Actions that are part of the loop but not exposed as MCP tools. Keeping
#: them in a tiny explicit table is better than adding a fake tool to the MCP
#: catalogue just so the planner can name it.
_INTERNAL_ACTIONS = {"agent.report"}


def _tool_specs() -> list[Any]:
    from ..api.tool_registry import all_tool_specs
    return all_tool_specs()


def _action(name: str, args: dict | None = None,
            rationale: str = "") -> Action:
    specs = {spec.name: spec for spec in _tool_specs()}
    spec = specs.get(name)
    # A tool the catalogue does not know is not executable by this agent,
    # unless it is one of the explicitly declared local actions.
    if spec is None and name not in _INTERNAL_ACTIONS:
        raise ValueError(f"unknown tool in plan: {name!r}")
    return Action(
        name=name,
        args=dict(args or {}),
        risk=spec.risk if spec else "read",
        phase=_PHASES.get(name, "verify"),
        rationale=rationale,
        requires_approval=spec.requires_approval if spec else False,
    )


class Planner:
    """Interface implemented by both planners (structural, not enforced)."""

    def plan(self, goal: str, context: dict, memory=None) -> Plan:
        raise NotImplementedError


class RulePlanner:
    """Cheap first, active later. No model, no hidden state."""

    def plan(self, goal: str, context: dict, memory=None) -> Plan:
        targets = context.get("targets") or []
        url = context.get("url") or (targets[0] if targets else "")
        if not url:
            raise ValueError("an objective needs at least one target URL")
        available = set(context.get("tool_names") or [])
        param = str(context.get("param") or "q")

        candidates = [
            ("xssentinel_discover", {"url": url}, "map the live input face"),
            ("xssentinel_profile", {"url": url, "param": param},
             "one-request reflection triage before spending attack traffic"),
            ("xssentinel_scan", {"url": url},
             "context-aware scan through the deterministic engine"),
            ("agent.report", {"url": url},
             "emit evidence-backed findings only"),
        ]
        steps = [
            _action(name, args, why)
            for name, args, why in candidates
            if not available or name in available
        ]
        if not steps:
            raise ValueError("the runner supports none of the rule-playbook tools")
        return Plan(goal=goal, steps=steps, source="rule",
                    rationale="cheap discovery before active probing")


def build_prompt(goal: str, context: dict) -> list[dict]:
    """The only thing a model sees: a compact state, never raw page content."""
    names = [spec.name for spec in _tool_specs()]
    summary = {
        "objective": goal,
        "targets": list(context.get("targets") or []),
        "known_signals": list(context.get("signals") or []),
        "budget": context.get("budget") or {},
    }
    return [
        {"role": "system", "content": (
            "You propose a tool sequence for an authorized web security test. "
            "Return ONLY a JSON array of objects with keys name, args, rationale. "
            "Use only the listed tool names. Do not claim that anything is "
            "vulnerable; the engine decides findings after replay.")},
        {"role": "user", "content": json.dumps(
            {"tools": names, "state": summary}, ensure_ascii=False)},
    ]


_JSON_ARRAY = re.compile(r"\[.*\]", re.S)


def _parse_proposal(text: str) -> list[dict]:
    match = _JSON_ARRAY.search(text or "")
    if not match:
        raise ValueError("planner proposal has no JSON array")
    raw = json.loads(match.group(0))
    if not isinstance(raw, list):
        raise ValueError("planner proposal must be a JSON array")
    return [item for item in raw if isinstance(item, dict)][:10]


class LLMPlanner:
    """Optional model-backed planner with a deterministic fallback.

    ``propose`` is a callable ``(goal, context) -> text``. Keeping it injected
    (instead of hard-wiring a provider) makes the loop testable and keeps the
    optional LLM dependency out of the executor's hot path.
    """

    def __init__(self, propose: Callable[[str, dict], str],
                 fallback: Planner | None = None) -> None:
        self._propose = propose
        self._fallback = fallback or RulePlanner()

    def plan(self, goal: str, context: dict, memory=None) -> Plan:
        try:
            text = self._propose(goal, context)
            valid = {spec.name for spec in _tool_specs()} | _INTERNAL_ACTIONS
            steps = []
            for item in _parse_proposal(text):
                name = str(item.get("name") or "")
                if name not in valid:
                    continue
                steps.append(_action(
                    name, item.get("args") or {},
                    str(item.get("rationale") or "")[:200]))
            if not steps:
                raise ValueError("no executable tool in proposal")
            plan = Plan(goal=goal, steps=steps, source="llm",
                        rationale="model-proposed, schema-validated")
            if memory is not None:
                memory.audit(context.get("engagement_id", ""),
                             "plan.llm_accepted", {"steps": len(steps)})
            return plan
        except Exception as exc:
            if memory is not None:
                memory.audit(context.get("engagement_id", ""),
                             "plan.llm_fallback", {"error": str(exc)[:200]})
            plan = self._fallback.plan(goal, context, memory)
            plan.rationale = f"llm fallback: {str(exc)[:120]}"
            return plan

