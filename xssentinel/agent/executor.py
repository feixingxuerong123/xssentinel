"""Planner–Executor loop with budgets, checkpoints and approval gates (Stage B).

The loop is intentionally small and observable:

    plan -> (budget/approval/cancel checks) -> action -> observation
         -> reflect (bounded) -> checkpoint -> repeat

It never decides that a finding is real. Only observations carrying the
``confirmed`` signal (produced by the deterministic engine) become findings.
"""
from __future__ import annotations

import time
from ..api.approvals import digest_args
from .contracts import Action, AgentResult, Budget, Observation, Plan
from .reflector import Reflector

__all__ = ["Executor"]


class Executor:
    """Execute a plan against a tool runner, recording every transition."""

    def __init__(self, memory, runner, reflector=None, events=None,
                 approvals=None, engagement=None, max_reflections: int = 3) -> None:
        self.memory = memory
        self.runner = runner
        self.reflector = reflector or Reflector()
        self.events = events
        self.approvals = approvals
        self.engagement = engagement
        self.max_reflections = max(0, int(max_reflections))

    # -- helpers ---------------------------------------------------------
    def _publish(self, engagement_id: str, event: str, data: dict) -> None:
        if self.events is None:
            return
        try:
            self.events.publish(engagement_id, event, data)
        except (TypeError, ValueError, RuntimeError):
            # Event delivery is observability, not the loop's verdict.
            pass

    def _reconstruct_plan(self, checkpoint: dict) -> Plan:
        raw = checkpoint.get("plan") or {}
        steps = [Action(**step) for step in raw.get("steps", [])]
        return Plan(goal=str(raw.get("goal") or ""), steps=steps,
                    rationale=str(raw.get("rationale") or ""),
                    source=str(raw.get("source") or "rule"))

    def _approval_ok(self, engagement_id: str, action: Action,
                     context: dict) -> bool:
        """True when this exact action is approved (or needs no approval)."""
        if self.engagement is None or self.engagement.mode == "auto":
            return True
        if not action.requires_approval:
            return True
        approved = set(context.get("approved_actions") or [])
        key = f"{action.name}:{action.args.get('url', '')}"
        if key in approved:
            return True
        approval_id = str(context.get("approval_id") or "")
        if not approval_id or self.approvals is None:
            return False
        ap = self.approvals.get(approval_id)
        if ap is None or ap.state != "approved":
            return False
        if ap.engagement_id != engagement_id or ap.tool != action.name:
            return False
        if ap.args_digest != digest_args(action.args):
            return False
        approved.add(key)
        context["approved_actions"] = sorted(approved)
        return True

    # -- main loop -------------------------------------------------------
    def run(self, plan: Plan | None = None, *, budget: Budget | None = None,
            cancel_event=None, context: dict | None = None,
            resume: bool = False) -> AgentResult:
        budget = budget or Budget()
        context = dict(context or {})
        engagement_id = str(context.get("engagement_id")
                            or (self.engagement.engagement_id
                                if self.engagement else "agent"))
        context["engagement_id"] = engagement_id

        checkpoint = self.memory.load_checkpoint(engagement_id) if (
            resume or plan is None) else None
        cursor = int(checkpoint.get("cursor", 0)) if checkpoint else 0
        if plan is None:
            if checkpoint is None:
                raise ValueError("resume requested but no checkpoint exists")
            plan = self._reconstruct_plan(checkpoint)

        steps: list[Action] = list(plan.steps)
        objective = plan.goal or str(context.get("objective") or "")
        findings: list[dict] = list(context.get("findings") or [])
        context["findings"] = findings
        context.setdefault("url", next(
            (s.args.get("url") for s in steps if s.args.get("url")), ""))

        started = time.monotonic()
        requests = 0
        cost = 0.0
        completed = 0
        reflections = 0
        status = "running"

        while cursor < len(steps):
            elapsed = time.monotonic() - started
            if cancel_event is not None and cancel_event.is_set():
                status = "cancelled"
                break
            if completed >= budget.max_steps:
                status = "budget_exhausted"
                break
            if requests >= budget.max_requests:
                status = "budget_exhausted"
                break
            if elapsed >= budget.max_seconds:
                status = "budget_exhausted"
                break
            if cost >= budget.max_cost_usd:
                status = "budget_exhausted"
                break

            action = steps[cursor]
            if not self.runner.supports(action.name):
                observation = Observation(
                    "act_unsupported", action.name, False,
                    error=f"runner does not support {action.name!r}",
                    signals=["no_signal"])
            else:
                if not self._approval_ok(engagement_id, action, context):
                    ap = None
                    if self.approvals is not None:
                        ap = self.approvals.create(
                            engagement_id, action.name, action.risk,
                            "agent requested an active action", action.args)
                    self.memory.save_checkpoint(
                        engagement_id, plan.to_dict(), cursor,
                        "awaiting_approval")
                    self._publish(engagement_id, "agent.approval_required", {
                        "approval_id": ap.approval_id if ap else "",
                        "tool": action.name, "args": dict(action.args)})
                    return AgentResult(
                        engagement_id, objective, "awaiting_approval",
                        completed_steps=completed, requests=requests,
                        elapsed=time.monotonic() - started,
                        findings=findings,
                        summary=(f"approval {ap.approval_id} required for "
                                 f"{action.name}" if ap else
                                 "approval required for " + action.name))

                action_id = f"act_{completed:03d}_{action.name}"
                self.memory.record_action(engagement_id, action_id, action)
                self._publish(engagement_id, "agent.action.started", {
                    "action_id": action_id, "tool": action.name,
                    "args": dict(action.args)})
                observation = self.runner(action, context)
                if not isinstance(observation, Observation):
                    observation = Observation(
                        action_id, action.name, False,
                        error="runner returned a non-Observation",
                        signals=["no_signal"])
                observation.action_id = action_id
                observation.tool = action.name

            self.memory.record_observation(engagement_id, observation)
            requests += observation.requests
            cost += observation.cost_usd
            self._publish(engagement_id, "agent.action.finished", {
                "action_id": observation.action_id, "tool": action.name,
                "ok": observation.ok, "signals": list(observation.signals)})

            if "confirmed" in observation.signals:
                for finding in observation.data.get("findings") or []:
                    if isinstance(finding, dict):
                        self.memory.add_finding(
                            engagement_id, observation.action_id, finding)
                        findings.append(finding)
                context["findings"] = findings

            reflection = self.reflector.reflect(observation, action, context)
            self.memory.audit(engagement_id, "agent.reflect",
                              reflection.to_dict())
            if (reflection.suggestion is not None
                    and reflections < self.max_reflections
                    and completed + 1 < budget.max_steps):
                steps.insert(cursor + 1, reflection.suggestion)
                reflections += 1

            cursor += 1
            completed += 1
            self.memory.save_checkpoint(engagement_id, plan.to_dict(),
                                        cursor, "running")

        if status == "running":
            status = "completed"
        self.memory.save_checkpoint(engagement_id, plan.to_dict(),
                                    cursor, status)
        self.memory.audit(engagement_id, "agent.finished", {
            "status": status, "completed_steps": completed,
            "requests": requests, "findings": len(findings)})
        self._publish(engagement_id, "agent.finished", {
            "status": status, "findings": len(findings)})
        return AgentResult(
            engagement_id, objective, status, completed_steps=completed,
            requests=requests, elapsed=time.monotonic() - started,
            findings=findings,
            summary=f"{status}: {completed} step(s), {len(findings)} finding(s)")
