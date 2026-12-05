"""Stage A4: approvals gate active actions before any request is sent.

The invariant: an assistant-mode engagement with an unapproved active scan
returns 428 and creates **no** job. Approving then replaying the same target
creates exactly one job. A swapped target must not inherit the approval.
"""
from __future__ import annotations

import http.client
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from xssentinel.api.approvals import (  # noqa: E402
    POLICY,
    ApprovalStore,
    digest_args,
)
from xssentinel.api.engagements import EngagementStore  # noqa: E402
from xssentinel.api.server import StdlibServer  # noqa: E402


def _engagement(name="lab", **kw):
    return EngagementStore().create(name, **kw)


# ---------------------------------------------------------------------------
# Policy / store
# ---------------------------------------------------------------------------
def test_policy_decides_read_active_and_deny():
    assistant = _engagement("assistant")
    auto = _engagement("auto", mode="auto")
    assert POLICY.decide("xssentinel_scan_status", assistant) == "auto"
    assert POLICY.decide("xssentinel_scan", assistant) == "ask"
    assert POLICY.decide("xssentinel_scan", auto) == "auto"
    forbidden = _engagement("forbidden",
                            roe={"forbidden_actions": ["xssentinel_scan"]})
    assert POLICY.decide("xssentinel_scan", forbidden) == "deny"


def test_digest_args_is_stable_and_does_not_embed_values():
    first = digest_args({"url": "http://secret.example/", "method": "GET"})
    assert first == digest_args({"method": "GET",
                                 "url": "http://secret.example/"})
    assert "secret.example" not in first
    assert first != digest_args({"url": "http://other.example/",
                                 "method": "GET"})


def test_store_crud_and_terminal_decision_is_idempotent():
    store = ApprovalStore()
    ap = store.create("eng_x", "xssentinel_scan", "active", "please approve",
                      {"url": "http://example.com/"})
    assert ap.state == "pending"
    assert store.get(ap.approval_id).state == "pending"
    assert store.list(state="pending", engagement_id="eng_x") == [ap]

    decided = store.decide(ap.approval_id, "approved", "tester")
    assert decided.state == "approved"
    assert decided.decided_by == "tester"
    assert store.decide(ap.approval_id, "denied").state == "approved"
    with pytest.raises(ValueError):
        store.decide(ap.approval_id, "maybe")


def test_store_sqlite_round_trip(tmp_path):
    path = str(tmp_path / "approvals.db")
    store = ApprovalStore(path)
    ap = store.create("eng_x", "xssentinel_scan", "active", "reason",
                      {"url": "http://example.com/"})
    store.decide(ap.approval_id, "denied")
    store.close()

    reopened = ApprovalStore(path)
    loaded = reopened.get(ap.approval_id)
    assert loaded.state == "denied"
    assert loaded.args_digest == ap.args_digest
    reopened.close()


# ---------------------------------------------------------------------------
# REST integration
# ---------------------------------------------------------------------------
@pytest.fixture
def api_server():
    server = StdlibServer(host="127.0.0.1", port=0)
    server.job_manager._reaper_stop.set()
    server.job_manager.start = lambda *args, **kwargs: None
    server.start_in_thread()
    yield server
    server.shutdown()


def _request(server, method, path, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
    headers, payload = {}, None
    if body is not None:
        headers["Content-Type"] = "application/json"
        payload = json.dumps(body).encode("utf-8")
    try:
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, json.loads(raw.decode("utf-8")) if raw else {}
    finally:
        conn.close()


def _make_engagement(server, name="lab", **kw):
    status, eng = _request(server, "POST", "/api/v1/engagements",
                           {"name": name, **kw})
    assert status == 201
    return eng["engagement_id"]


def test_active_scan_requires_approval_and_creates_no_job(api_server):
    eid = _make_engagement(api_server)
    status, body = _request(api_server, "POST", "/api/v1/scans", {
        "url": "http://example.com/search?q=1", "engagement_id": eid,
    })
    assert status == 428
    assert body["error"] == "approval_required"
    assert body["approval_id"].startswith("apr_")
    assert api_server.job_manager.list_jobs() == []

    status, listing = _request(api_server, "GET", "/api/v1/approvals", )
    assert status == 200 and listing["total"] == 1
    assert listing["approvals"][0]["state"] == "pending"


def test_approve_then_scan_creates_one_job_and_emits_audit(api_server):
    eid = _make_engagement(api_server)
    status, pending = _request(api_server, "POST", "/api/v1/scans", {
        "url": "http://example.com/", "engagement_id": eid,
    })
    apid = pending["approval_id"]
    status, decided = _request(
        api_server, "POST", f"/api/v1/approvals/{apid}/approve")
    assert status == 200 and decided["state"] == "approved"

    replay = list(api_server.events.subscribe(eid).replay)
    assert [ev.event for ev in replay] == [
        "approval.requested", "approval.approved",
    ]

    status, job = _request(api_server, "POST", "/api/v1/scans", {
        "url": "http://example.com/", "engagement_id": eid,
        "approval_id": apid,
    })
    assert status == 202
    assert len(api_server.job_manager.list_jobs()) == 1


def test_denied_approval_cannot_be_reused(api_server):
    eid = _make_engagement(api_server)
    status, pending = _request(api_server, "POST", "/api/v1/scans", {
        "url": "http://example.com/", "engagement_id": eid,
    })
    apid = pending["approval_id"]
    status, _ = _request(api_server, "POST",
                         f"/api/v1/approvals/{apid}/deny")
    assert status == 200
    status, body = _request(api_server, "POST", "/api/v1/scans", {
        "url": "http://example.com/", "engagement_id": eid,
        "approval_id": apid,
    })
    assert status == 403
    assert body["error"] == "approval_not_granted"
    assert api_server.job_manager.list_jobs() == []


def test_approval_is_bound_to_its_target(api_server):
    eid = _make_engagement(api_server)
    status, pending = _request(api_server, "POST", "/api/v1/scans", {
        "url": "http://example.com/one", "engagement_id": eid,
    })
    apid = pending["approval_id"]
    _request(api_server, "POST", f"/api/v1/approvals/{apid}/approve")
    status, body = _request(api_server, "POST", "/api/v1/scans", {
        "url": "http://example.com/two", "engagement_id": eid,
        "approval_id": apid,
    })
    assert status == 403 and body["error"] == "approval_not_granted"


def test_approval_from_another_engagement_is_rejected(api_server):
    eid_a = _make_engagement(api_server, "a")
    eid_b = _make_engagement(api_server, "b")
    status, pending = _request(api_server, "POST", "/api/v1/scans", {
        "url": "http://example.com/", "engagement_id": eid_a,
    })
    apid = pending["approval_id"]
    _request(api_server, "POST", f"/api/v1/approvals/{apid}/approve")
    status, body = _request(api_server, "POST", "/api/v1/scans", {
        "url": "http://example.com/", "engagement_id": eid_b,
        "approval_id": apid,
    })
    assert status == 403 and body["error"] == "approval_not_granted"


def test_approval_endpoints_require_key_when_configured():
    server = StdlibServer(host="127.0.0.1", port=0, api_key="k")
    server.start_in_thread()
    try:
        assert _request(server, "GET", "/api/v1/approvals")[0] == 401
    finally:
        server.shutdown()
