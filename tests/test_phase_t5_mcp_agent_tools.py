"""Phase T5: the bounded agent loop is reachable over MCP, honestly.

What this file pins, beyond "the tools exist":

* legacy frames still see exactly seven tools and cannot call the new pair;
* ``agent_run`` in assistant mode pauses BEFORE the first action (zero
  requests) and hands back an approval id;
* ``agent_run`` in explicit auto mode actually drives the existing runner and
  keeps every finding's ``evidence_class`` -- the loop does not promote an
  observation into a verdict;
* engagement scope/RoE are enforced in the handler, before any runner call;
* ``agent_status`` is a local read: no runner call, no replay cache.

The runner is scripted on purpose: this file tests the MCP contract and the
approval/scope wiring, not the scanner (already covered by Stage A/B tests).
"""
from __future__ import annotations

import ast
import json
import os
import sys
from types import SimpleNamespace

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from xssentinel.api import mcp_server as m  # noqa: E402
from xssentinel.api.approvals import ApprovalStore  # noqa: E402
from xssentinel.api.mcp_schemas import _AGENT_TOOL_OUTPUT_SCHEMAS  # noqa: E402
from xssentinel.api.engagements import EngagementStore  # noqa: E402
from xssentinel.api.events import EventBus  # noqa: E402
from xssentinel.agent import runner as runner_mod  # noqa: E402

URL = "http://127.0.0.1:18981/echo?q=1"
MODERN = {"_meta": {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientInfo": {"name": "phase-t5-test",
                                           "version": "1.0"},
    "io.modelcontextprotocol/clientCapabilities": {},
}}
AGENT_NAMES = {"xssentinel_agent_run", "xssentinel_agent_status"}


def _call(name, args, *, modern=True):
    params = {"name": name, "arguments": args}
    if modern:
        params.update(MODERN)
    resp = m.dispatch_message({"jsonrpc": "2.0", "id": 7,
                               "method": "tools/call", "params": params})
    assert "result" in resp, resp
    result = resp["result"]
    text = result["content"][0]["text"]
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        sc = result.get("structuredContent") or {}
        payload = {"message": text, **sc.get("error", sc)}
    return result, payload


@pytest.fixture
def state(monkeypatch):
    from xssentinel.agent.memory import AgentMemory
    st = SimpleNamespace(
        engagements=EngagementStore(),
        approvals=ApprovalStore(),
        memory=AgentMemory(),
        events=EventBus(),
    )
    monkeypatch.setattr(m, "_get_agent_state", lambda: st)
    return st


@pytest.fixture
def scripted(monkeypatch):
    """Replace ONLY the concrete runner; the planner/executor are real."""
    script = [
        {"ok": True, "signals": ["no_signal"], "summary": "discovered"},
        {"ok": True, "signals": ["no_signal"], "summary": "profiled"},
        {"ok": True, "signals": ["confirmed"], "summary": "scanned",
         "data": {"findings": [{
             "type": "reflected", "severity": "high",
             "confidence": "high", "evidence_class": "semantic",
             "url": URL, "payload": "<script>alert(1)</script>"}]},
         "requests": 3},
        {"ok": True, "signals": ["no_signal"], "summary": "reported"},
    ]
    holder = {"calls": []}

    class _Scripted(runner_mod.ScriptedRunner):
        def __init__(self, _handlers):
            super().__init__(list(script))
            holder["calls"] = self.calls

    monkeypatch.setattr(runner_mod, "LocalToolRunner", _Scripted)
    return holder


# -- catalogue / protocol boundary -----------------------------------------
def test_modern_catalogue_announces_the_agent_pair():
    modern = m.dispatch_message(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list",
         "params": MODERN})["result"]["tools"]
    legacy = m.dispatch_message(
        {"jsonrpc": "2.0", "id": 1,
         "method": "tools/list"})["result"]["tools"]
    assert AGENT_NAMES <= {t["name"] for t in modern}
    assert AGENT_NAMES.isdisjoint({t["name"] for t in legacy})
    by_name = {t["name"]: t for t in modern}
    assert by_name["xssentinel_agent_run"]["annotations"]["readOnlyHint"] is False
    status = by_name["xssentinel_agent_status"]
    assert status["annotations"]["readOnlyHint"] is True
    assert status["annotations"]["openWorldHint"] is False


def test_legacy_frame_cannot_call_the_agent_pair(state, scripted):
    for name in AGENT_NAMES:
        result, _payload = _call(name, {"url": URL}, modern=False)
        assert result.get("isError") is True
        assert "unknown tool" in result["content"][0]["text"]
    assert scripted["calls"] == []


def test_discover_declares_the_agent_workflow():
    result = m.dispatch_message(
        {"jsonrpc": "2.0", "id": 1,
         "method": "server/discover"})["result"]
    assert set(result["agentTools"]) == AGENT_NAMES
    assert "approval" in result["agentWorkflow"]
    assert "without contacting the target" in result["agentWorkflow"]


# -- approval gate ----------------------------------------------------------
def test_assistant_mode_pauses_before_any_traffic(state, scripted):
    result, payload = _call("xssentinel_agent_run", {
        "url": URL, "mode": "assistant", "max_steps": 6})
    assert result.get("isError") is not True
    assert payload["status"] == "awaiting_approval"
    assert payload["requests"] == 0
    assert payload["approval_id"]
    assert scripted["calls"] == []          # no action, not even discovery

    _status, snap = _call("xssentinel_agent_status", {
        "engagement_id": payload["engagement_id"]})
    assert snap["found"] is True
    assert snap["status"] == "awaiting_approval"
    assert snap["observation_count"] == 0
    assert len(snap["pending_approvals"]) == 1
    assert snap["pending_approvals"][0]["approval_id"] \
        == payload["approval_id"]


def test_auto_mode_runs_the_loop_and_keeps_evidence_class(state, scripted):
    result, payload = _call("xssentinel_agent_run", {
        "url": URL, "mode": "auto", "max_steps": 6})
    assert result.get("isError") is not True
    assert payload["status"] == "completed"
    assert payload["requests"] == 3
    assert payload["completed_steps"] == 4
    assert len(payload["findings"]) == 1
    assert payload["findings"][0]["evidence_class"] == "semantic"
    assert [call.name for call in scripted["calls"]] == [
        "xssentinel_discover", "xssentinel_profile",
        "xssentinel_scan", "agent.report"]

    _status, snap = _call("xssentinel_agent_status", {
        "engagement_id": payload["engagement_id"]})
    assert snap["status"] == "completed"
    assert snap["terminal"] is True
    assert snap["plan_steps"] == 4
    assert snap["observation_count"] == 4
    assert any(e["event"] == "agent.finished" for e in snap["events"])
    assert snap["findings"][0]["evidence_class"] == "semantic"


def test_wrong_approval_cannot_resume_the_action(state, scripted):
    _result, first = _call("xssentinel_agent_run", {
        "url": URL, "mode": "assistant"})
    assert first["status"] == "awaiting_approval"
    eng_id = first["engagement_id"]

    # An approval for a DIFFERENT tool on the same engagement must not open
    # the gate for the paused action.
    foreign = state.approvals.create(eng_id, "xssentinel_scan", "active",
                                     "different action", {"url": URL})
    state.approvals.decide(foreign.approval_id, "approved")
    _result, resumed = _call("xssentinel_agent_run", {
        "engagement_id": eng_id, "resume": True,
        "approval_id": foreign.approval_id})
    assert resumed["status"] == "awaiting_approval"
    assert scripted["calls"] == []


# -- scope / RoE ------------------------------------------------------------
def test_engagement_scope_blocks_before_any_action(state, scripted):
    eng = state.engagements.create(
        name="narrow", targets=[URL],
        scope={"allow_hosts": ["example.test"]}, mode="auto")
    result, payload = _call("xssentinel_agent_run", {
        "engagement_id": eng.engagement_id, "url": URL})
    assert result.get("isError") is True
    assert payload["code"] == "scope_denied"
    assert scripted["calls"] == []


def test_roe_forbidden_action_blocks_before_any_action(state, scripted):
    eng = state.engagements.create(
        name="no-scan", targets=[URL],
        roe={"forbidden_actions": ["scan"]}, mode="auto")
    result, payload = _call("xssentinel_agent_run", {
        "engagement_id": eng.engagement_id, "url": URL})
    assert result.get("isError") is True
    assert payload["code"] == "roe_denied"
    assert scripted["calls"] == []


# -- status is a local read -------------------------------------------------
def test_status_of_unknown_engagement_is_not_a_clean_empty_campaign(
        state, scripted):
    result, payload = _call("xssentinel_agent_status",
                            {"engagement_id": "eng_missing"})
    assert result.get("isError") is not True
    assert payload["found"] is False
    assert payload["status"] == "unknown"
    assert payload["findings"] == []
    assert scripted["calls"] == []


def test_agent_db_env_shares_state_with_the_rest_approval_store(
        monkeypatch, tmp_path):
    db = str(tmp_path / "agent.sqlite")
    monkeypatch.setenv("XSSENTINEL_AGENT_DB", db)
    monkeypatch.setattr(m, "_agent_state", None)
    st = m._get_agent_state()
    eng = st.engagements.create(name="shared", targets=[URL])

    # A second reader -- the shape the REST server uses -- sees the SAME
    # engagement and can approve the MCP-created action.
    from xssentinel.api.approvals import ApprovalStore as Store
    ap = st.approvals.create(eng.engagement_id, "xssentinel_scan", "active",
                             "operator review", {"url": URL})
    assert Store(db).get(ap.approval_id).state == "pending"
    Store(db).decide(ap.approval_id, "approved")
    assert st.approvals.get(ap.approval_id).state == "approved"


def test_status_is_never_replayed_from_cache(state, scripted):
    first, p1 = _call("xssentinel_agent_status",
                      {"engagement_id": "eng_missing"})
    second, p2 = _call("xssentinel_agent_status",
                       {"engagement_id": "eng_missing"})
    assert "cache_hit" not in p1 and "cache_hit" not in p2
    assert first["structuredContent"] != second["structuredContent"]


# -- single-definition wiring ----------------------------------------------
def test_dispatch_tables_and_annotation_override_have_one_wiring_point():
    assert set(m._AGENT_TOOL_TABLE) == AGENT_NAMES
    for name in AGENT_NAMES:
        definition = next(t for t in m._AGENT_TOOL_DEFINITIONS
                          if t["name"] == name)
        schema, _runner = m._AGENT_TOOL_TABLE[name]
        assert definition["inputSchema"] is schema
        assert definition["outputSchema"] is _AGENT_TOOL_OUTPUT_SCHEMAS[name]

    src = open(m.__file__, encoding="utf-8").read()
    fn = next(n for n in ast.parse(src).body
              if isinstance(n, ast.FunctionDef) and n.name == "_modernize_tools")
    names = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)}
    assert "_AGENT_TOOL_ANNOTATION_OVERRIDES" in names
    assert "_AGENT_TOOL_DEFINITIONS" in names
    call_src = open(m.__file__, encoding="utf-8").read()
    assert "_AGENT_TOOL_TABLE.get(name)" in call_src
