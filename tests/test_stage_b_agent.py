"""Stage B: planner–executor loop, memory, reflection and approval gates.

These tests never ask a model to decide a finding. They use scripted
observations so the loop's control flow is measured, not the scanner's
detection quality (which has its own gates).
"""
from __future__ import annotations

import json
import os
import sys
import threading

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from xssentinel.agent import (  # noqa: E402
    AgentMemory,
    Budget,
    Executor,
    LLMPlanner,
    Reflector,
    RulePlanner,
    ScriptedRunner,
)
from xssentinel.agent.__main__ import build_parser  # noqa: E402
from xssentinel.agent.contracts import (  # noqa: E402
    Action,
    Observation,
    Plan,
)
from xssentinel.api.approvals import ApprovalStore  # noqa: E402
from xssentinel.api.engagements import EngagementStore  # noqa: E402
from xssentinel.api.events import EventBus  # noqa: E402

URL = "http://example.com/search?q=1"


# ---------------------------------------------------------------------------
# Planners
# ---------------------------------------------------------------------------
def test_rule_planner_is_cheap_first_and_reads_tool_contracts():
    plan = RulePlanner().plan("find XSS", {"targets": [URL]})
    assert [step.name for step in plan.steps] == [
        "xssentinel_discover", "xssentinel_profile",
        "xssentinel_scan", "agent.report",
    ]
    assert plan.source == "rule"
    risks = {step.name: step.risk for step in plan.steps}
    # MCP annotations are deliberately conservative: every tool that sends
    # traffic is "active", even the cheap discovery probes.
    assert risks["xssentinel_discover"] == "active"
    assert risks["xssentinel_scan"] == "active"
    scan = next(s for s in plan.steps if s.name == "xssentinel_scan")
    assert scan.requires_approval is True


def test_rule_planner_adapts_to_runner_capability():
    plan = RulePlanner().plan("find XSS", {
        "url": URL, "tool_names": ["xssentinel_scan", "agent.report"]})
    assert [s.name for s in plan.steps] == [
        "xssentinel_scan", "agent.report"]


def test_rule_planner_requires_a_target():
    with pytest.raises(ValueError):
        RulePlanner().plan("find XSS", {})


def test_llm_planner_accepts_schema_valid_proposal():
    proposal = json.dumps([
        {"name": "xssentinel_scan", "args": {"url": URL},
         "rationale": "context-aware scan"},
        {"name": "agent.report", "args": {"url": URL}, "rationale": "report"},
    ])
    planner = LLMPlanner(lambda goal, ctx: "```json\n" + proposal + "\n```")
    plan = planner.plan("find XSS", {"url": URL, "engagement_id": "eng_x"})
    assert plan.source == "llm"
    assert [s.name for s in plan.steps] == [
        "xssentinel_scan", "agent.report"]


def test_llm_planner_drops_unknown_tools_and_falls_back_on_garbage():
    planner = LLMPlanner(lambda goal, ctx: json.dumps([
        {"name": "run_shell", "args": {}},
    ]))
    plan = planner.plan("find XSS", {"url": URL})
    assert plan.source == "rule"  # no executable tool -> fallback

    memory = AgentMemory()
    broken = LLMPlanner(lambda goal, ctx: "not json at all")
    plan = broken.plan("find XSS", {"url": URL, "engagement_id": "eng_x"},
                       memory)
    assert plan.source == "rule"
    assert any(e["event"] == "plan.llm_fallback"
               for e in memory.events("eng_x"))


# ---------------------------------------------------------------------------
# Reflector
# ---------------------------------------------------------------------------
def test_reflector_classifies_closed_vocabulary():
    reflector = Reflector()
    cases = [
        ({"ok": True, "signals": ["confirmed"]}, "confirmed"),
        ({"ok": True, "signals": ["candidate"]}, "candidate"),
        ({"ok": False, "error": "WAF blocked request"}, "waf"),
        ({"ok": False, "error": "connection timeout"}, "transport"),
        ({"ok": False, "error": "401 unauthorized"}, "auth_lost"),
        ({"ok": False, "error": "scope_denied"}, "scope"),
        ({"ok": True, "signals": []}, "no_signal"),
    ]
    for raw, expected in cases:
        obs = Observation("a", "xssentinel_scan", raw["ok"],
                          signals=raw.get("signals") or [],
                          error=raw.get("error"))
        assert reflector.classify(obs) == expected


def test_reflector_suggests_only_bounded_recovery():
    reflector = Reflector()
    candidate = Observation("a", "xssentinel_scan", True,
                            signals=["candidate"])
    result = reflector.reflect(candidate, Action("xssentinel_scan", {"url": URL}))
    assert result.suggestion is not None
    assert result.suggestion.name == "xssentinel_verify"

    auth = Observation("b", "xssentinel_scan", False,
                       error="401 unauthorized")
    result = reflector.reflect(auth, Action("xssentinel_scan", {"url": URL}))
    assert result.suggestion is None  # must ask the operator, not guess


# ---------------------------------------------------------------------------
# Memory
# ---------------------------------------------------------------------------
def test_memory_checkpoint_findings_and_jsonl_replay(tmp_path):
    path = str(tmp_path / "agent.db")
    memory = AgentMemory(path, artifacts_dir=str(tmp_path / "artifacts"))
    plan = RulePlanner().plan("find XSS", {"url": URL})
    memory.record_action("eng_x", "act_0", plan.steps[0])
    memory.record_observation(
        "eng_x", Observation("act_0", plan.steps[0].name, True,
                             signals=["confirmed"],
                             data={"findings": [{"type": "reflected"}]}))
    memory.add_finding("eng_x", "act_0", {"type": "reflected", "severity": "high"})
    memory.save_checkpoint("eng_x", plan.to_dict(), 2, "running")
    memory.audit("eng_x", "agent.action.started", {"tool": "xssentinel_scan"})

    cp = memory.load_checkpoint("eng_x")
    assert cp["cursor"] == 2 and cp["status"] == "running"
    assert cp["plan"]["steps"][0]["name"] == "xssentinel_discover"
    assert memory.findings("eng_x")[0]["severity"] == "high"

    exported = memory.export_jsonl("eng_x")
    lines = [json.loads(line) for line in open(exported, encoding="utf-8")]
    assert {line["kind"] for line in lines} >= {
        "event", "observation", "finding"}
    memory.close()


# ---------------------------------------------------------------------------
# Executor
# ---------------------------------------------------------------------------
def _executor(runner, *, memory=None, events=None, approvals=None,
              engagement=None, max_reflections=3):
    return Executor(
        memory or AgentMemory(), runner, reflector=Reflector(),
        events=events or EventBus(), approvals=approvals,
        engagement=engagement, max_reflections=max_reflections)


def test_executor_completes_plan_and_records_findings():
    finding = {"type": "reflected", "severity": "high",
               "evidence_class": "browser-executed", "url": URL}
    runner = ScriptedRunner([
        {"ok": True, "signals": ["no_signal"]},
        {"ok": True, "signals": ["no_signal"]},
        {"ok": True, "signals": ["confirmed"],
         "data": {"findings": [finding]}, "requests": 12},
        {"ok": True, "signals": []},
    ])
    memory = AgentMemory()
    events = EventBus()
    plan = RulePlanner().plan("find XSS", {"url": URL, "engagement_id": "eng_x"})
    result = _executor(runner, memory=memory, events=events).run(
        plan, context={"engagement_id": "eng_x", "url": URL})

    assert result.status == "completed"
    assert result.completed_steps == 4
    assert result.requests == 12
    assert result.findings == [finding]
    stored = memory.findings("eng_x")
    assert len(stored) == 1
    assert stored[0]["type"] == "reflected"
    assert stored[0]["evidence_class"] == "browser-executed"
    assert stored[0]["action_id"] == "act_002_xssentinel_scan"
    assert any(e["event"] == "agent.finished" for e in memory.events("eng_x"))
    assert len(list(events.subscribe("eng_x").replay)) >= 4


def test_executor_stops_on_budget_and_cancel():
    runner = ScriptedRunner([{"ok": True, "signals": ["no_signal"]}] * 4)
    plan = RulePlanner().plan("find XSS", {"url": URL})
    result = _executor(runner).run(
        plan, budget=Budget(max_steps=2),
        context={"engagement_id": "eng_x", "url": URL})
    assert result.status == "budget_exhausted"
    assert result.completed_steps == 2

    cancelled = threading.Event()
    cancelled.set()
    result = _executor(ScriptedRunner([{}])).run(
        plan, cancel_event=cancelled,
        context={"engagement_id": "eng_cancel", "url": URL})
    assert result.status == "cancelled"
    assert result.completed_steps == 0


def test_reflection_inserts_one_verify_action():
    runner = ScriptedRunner([
        {"ok": True, "signals": ["no_signal"]},
        {"ok": True, "signals": ["no_signal"]},
        {"ok": True, "signals": ["candidate"], "data": {"findings": []}},
        {"ok": True, "signals": ["no_signal"]},
        {"ok": True, "signals": []},
    ])
    plan = RulePlanner().plan("find XSS", {"url": URL})
    result = _executor(runner).run(
        plan, context={"engagement_id": "eng_x", "url": URL})
    assert result.status == "completed"
    assert [call.name for call in runner.calls] == [
        "xssentinel_discover", "xssentinel_profile", "xssentinel_scan",
        "xssentinel_verify", "agent.report"]


def test_reflection_budget_caps_retries():
    # Every action is a transport failure; the reflector wants to retry each,
    # but max_reflections=1 allows only one extra action.
    runner = ScriptedRunner([{"ok": False, "error": "timeout"}] * 10)
    plan = Plan("find XSS", [Action("xssentinel_scan", {"url": URL})])
    result = _executor(runner, max_reflections=1).run(
        plan, context={"engagement_id": "eng_x", "url": URL})
    assert result.completed_steps == 2


def test_assistant_mode_pauses_before_active_action_then_resumes():
    engagement = EngagementStore().create("lab", mode="assistant")
    approvals = ApprovalStore()
    events = EventBus()
    runner = ScriptedRunner([
        {"ok": True, "signals": ["no_signal"]},
        {"ok": True, "signals": ["no_signal"]},
        {"ok": True, "signals": []},
        {"ok": True, "signals": []},
    ])
    plan = RulePlanner().plan("find XSS", {"url": URL})
    executor = _executor(runner, approvals=approvals, events=events,
                         engagement=engagement)
    context = {"engagement_id": engagement.engagement_id, "url": URL}

    paused = executor.run(plan, context=dict(context))
    assert paused.status == "awaiting_approval"
    assert runner.calls == []  # no traffic before the first approval
    pending = approvals.list(state="pending")
    assert len(pending) == 1 and pending[0].tool == "xssentinel_discover"

    approvals.decide(pending[0].approval_id, "approved")
    resumed = executor.run(
        resume=True,
        context={**context, "approval_id": pending[0].approval_id})
    # The next action is also active, so it needs its own approval.
    assert resumed.status == "awaiting_approval"
    assert [call.name for call in runner.calls] == ["xssentinel_discover"]
    second = approvals.list(state="pending")
    assert len(second) == 1 and second[0].tool == "xssentinel_profile"


def test_wrong_approval_cannot_resume_active_action():
    engagement = EngagementStore().create("lab", mode="assistant")
    approvals = ApprovalStore()
    other = approvals.create(engagement.engagement_id, "xssentinel_scan",
                             "active", "for another target",
                             {"url": "http://other.example/"})
    approvals.decide(other.approval_id, "approved")
    runner = ScriptedRunner([{"ok": True, "signals": ["no_signal"]}] * 4)
    plan = RulePlanner().plan("find XSS", {"url": URL})
    result = _executor(runner, approvals=approvals,
                       engagement=engagement).run(
        plan, context={"engagement_id": engagement.engagement_id,
                       "url": URL, "approval_id": other.approval_id})
    assert result.status == "awaiting_approval"


def test_unsupported_tool_is_recorded_as_observation():
    runner = ScriptedRunner([])
    runner.supports = lambda name: False
    plan = Plan("find XSS", [Action("xssentinel_discover", {"url": URL})])
    memory = AgentMemory()
    result = _executor(runner, memory=memory).run(
        plan, context={"engagement_id": "eng_x", "url": URL})
    assert result.status == "completed"
    assert memory.observations("eng_x")[0]["ok"] is False


# ---------------------------------------------------------------------------
# CLI contract
# ---------------------------------------------------------------------------
def test_cli_parser_defaults_are_conservative():
    args = build_parser().parse_args(["--url", URL])
    assert args.mode == "assistant"
    assert args.max_steps == 40
    assert args.max_seconds == 600.0
    assert args.headless is False
    assert args.resume is False
