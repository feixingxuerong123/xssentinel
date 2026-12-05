"""Stage A2: engagements, machine-readable scope/RoE, and scope-denied scans.

The rule pinned here: a denied target produces **zero** jobs and therefore
zero attack traffic. A scope check that only hides findings is not a control.
"""
from __future__ import annotations

import http.client
import json
import os
import sqlite3
import sys
from datetime import datetime

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from xssentinel.api.engagements import (  # noqa: E402
    EngagementStore,
    action_allowed,
    normalize_roe,
    normalize_scope,
    target_allowed,
)
from xssentinel.api.events import EventBus  # noqa: E402
from xssentinel.api.jobs import JobManager  # noqa: E402
from xssentinel.api.persistence import SqliteJobStore  # noqa: E402
from xssentinel.api.server import StdlibServer  # noqa: E402


# ---------------------------------------------------------------------------
# Scope / RoE pure functions
# ---------------------------------------------------------------------------
def test_normalize_scope_canonicalises():
    scope = normalize_scope({
        "allow_hosts": ["Example.COM.", "*.Internal.test"],
        "deny_hosts": "bad.example.com",
        "allow_paths": ["/api/"],
        "max_rps": "3.5",
    })
    assert scope["allow_hosts"] == ["example.com", "*.internal.test"]
    assert scope["deny_hosts"] == ["bad.example.com"]
    assert scope["max_rps"] == 3.5


def test_normalize_scope_rejects_bad_input():
    with pytest.raises(ValueError):
        normalize_scope({"max_rps": "fast"})
    with pytest.raises(ValueError):
        normalize_scope(["not", "an", "object"])


def test_target_allowed_exact_wildcard_and_deny_precedence():
    scope = normalize_scope({
        "allow_hosts": ["example.com", "*.internal.test"],
        "deny_hosts": ["bad.example.com"],
    })
    assert target_allowed("https://example.com/x?q=1", scope)[0] is True
    assert target_allowed("https://a.internal.test/", scope)[0] is True
    assert target_allowed("https://internal.test/", scope)[0] is False
    assert target_allowed("https://bad.example.com/", scope)[0] is False
    assert target_allowed("https://evil.test/", scope)[0] is False


def test_target_allowed_path_allowlist():
    scope = normalize_scope({"allow_paths": ["/api/", "/public"]})
    assert target_allowed("https://any.host/api/v1?q=1", scope)[0] is True
    assert target_allowed("https://any.host/admin", scope)[0] is False


def test_target_allowed_empty_scope_keeps_legacy_behaviour():
    assert target_allowed("http://anything.test/", {})[0] is True
    assert target_allowed("not a url", {})[0] is False


def test_action_allowed_forbidden_and_hours():
    roe = normalize_roe({
        "forbidden_actions": ["post_exploit"],
        "allowed_hours": [[9, 17]],
    })
    morning = datetime(2026, 12, 5, 10, 0)
    night = datetime(2026, 12, 5, 22, 0)
    assert action_allowed(roe, "scan", now=morning)[0] is True
    assert action_allowed(roe, "post_exploit", now=morning)[0] is False
    assert action_allowed(roe, "scan", now=night)[0] is False
    with pytest.raises(ValueError):
        normalize_roe({"allowed_hours": [[20, 8]]})


# ---------------------------------------------------------------------------
# Store
# ---------------------------------------------------------------------------
def test_store_crud_in_memory():
    store = EngagementStore()
    eng = store.create("lab", targets=["http://example.com"],
                       scope={"allow_hosts": ["example.com"]},
                       roe={"forbidden_actions": ["post_exploit"]})
    assert eng.engagement_id.startswith("eng_")
    assert store.get(eng.engagement_id).name == "lab"
    assert [e.engagement_id for e in store.list()] == [eng.engagement_id]
    assert store.add_scan(eng.engagement_id, "scan_1") is True
    assert store.add_scan(eng.engagement_id, "scan_1") is True  # no duplicate
    assert store.get(eng.engagement_id).scan_ids == ["scan_1"]
    assert store.delete(eng.engagement_id) is True
    assert store.get(eng.engagement_id) is None


def test_store_sqlite_round_trip(tmp_path):
    path = str(tmp_path / "engagements.db")
    store = EngagementStore(path)
    eng = store.create("sqlite-lab", scope={"allow_paths": ["/api/"]})
    store.add_scan(eng.engagement_id, "scan_x")
    store.close()

    reopened = EngagementStore(path)
    loaded = reopened.get(eng.engagement_id)
    assert loaded.name == "sqlite-lab"
    assert loaded.scope["allow_paths"] == ["/api/"]
    assert loaded.scan_ids == ["scan_x"]
    reopened.close()


def test_job_migration_from_pre_a2_database(tmp_path):
    """A long-lived jobs.db must gain the column without losing old rows."""
    path = str(tmp_path / "old.db")
    conn = sqlite3.connect(path)
    conn.execute("""CREATE TABLE jobs (
        scan_id TEXT PRIMARY KEY, target_url TEXT NOT NULL,
        method TEXT NOT NULL DEFAULT 'GET',
        params TEXT NOT NULL DEFAULT '{}', data TEXT NOT NULL DEFAULT '{}',
        options TEXT NOT NULL DEFAULT '{}',
        state TEXT NOT NULL DEFAULT 'pending',
        created_at TEXT NOT NULL DEFAULT '', started_at TEXT NOT NULL DEFAULT '',
        finished_at TEXT NOT NULL DEFAULT '', error TEXT,
        findings TEXT NOT NULL DEFAULT '[]',
        finding_count INTEGER NOT NULL DEFAULT 0,
        hygiene_count INTEGER NOT NULL DEFAULT 0,
        high_severity_count INTEGER NOT NULL DEFAULT 0,
        requests_made INTEGER NOT NULL DEFAULT 0,
        waf_name TEXT, coverage_summary TEXT,
        seq INTEGER NOT NULL DEFAULT 0)""")
    conn.execute(
        "INSERT INTO jobs (scan_id, target_url, state) VALUES (?, ?, ?)",
        ("old_1", "http://legacy.test/", "completed"))
    conn.commit()
    conn.close()

    store = SqliteJobStore(path)
    columns = {row[1] for row in store._conn.execute("PRAGMA table_info(jobs)")}
    assert "engagement_id" in columns
    assert store.load("old_1")["engagement_id"] == ""
    store.close()


def test_events_carry_engagement_id():
    bus = EventBus()
    mgr = JobManager(events=bus)
    job = mgr.create("http://example.com/", engagement_id="eng_test")
    assert bus.subscribe(job.scan_id).replay[0].data["engagement_id"] == "eng_test"


# ---------------------------------------------------------------------------
# REST integration
# ---------------------------------------------------------------------------
@pytest.fixture
def api_server():
    server = StdlibServer(host="127.0.0.1", port=0)
    # Stop the dispatcher: these tests assert job creation, not real scans.
    server.job_manager._reaper_stop.set()
    server.job_manager.start = lambda *args, **kwargs: None
    server.start_in_thread()
    yield server
    server.shutdown()


def _request(server, method, path, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
    headers = {}
    payload = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        payload = json.dumps(body).encode("utf-8")
    try:
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        status = resp.status
    finally:
        conn.close()
    return status, json.loads(raw.decode("utf-8")) if raw else {}


def test_rest_engagement_crud(api_server):
    status, created = _request(api_server, "POST", "/api/v1/engagements", {
        "name": "lab",
        "targets": ["http://example.com"],
        "scope": {"allow_hosts": ["example.com"]},
        "roe": {"forbidden_actions": ["post_exploit"]},
    })
    assert status == 201
    eid = created["engagement_id"]
    assert created["scope"]["allow_hosts"] == ["example.com"]

    status, listed = _request(api_server, "GET", "/api/v1/engagements")
    assert status == 200 and listed["total"] == 1

    status, detail = _request(api_server, "GET", f"/api/v1/engagements/{eid}")
    assert status == 200 and detail["name"] == "lab"

    status, deleted = _request(api_server, "DELETE", f"/api/v1/engagements/{eid}")
    assert status == 200 and deleted["deleted"] == eid


def test_rest_creates_engagement_with_invalid_roe(api_server):
    status, body = _request(api_server, "POST", "/api/v1/engagements", {
        "name": "bad", "roe": {"allowed_hours": [[22, 6]]},
    })
    assert status == 400
    assert body["error"] == "invalid_engagement"


def test_rest_scan_inside_engagement(api_server):
    status, eng = _request(api_server, "POST", "/api/v1/engagements", {
        "name": "lab", "mode": "auto",
        "scope": {"allow_hosts": ["example.com"]},
    })
    eid = eng["engagement_id"]
    status, job = _request(api_server, "POST", "/api/v1/scans", {
        "url": "http://example.com/search?q=1", "engagement_id": eid,
    })
    assert status == 202
    assert job["engagement_id"] == eid
    scan_id = job["scan_id"]

    status, detail = _request(api_server, "GET", f"/api/v1/scans/{scan_id}")
    assert detail["engagement_id"] == eid
    status, eng_detail = _request(api_server, "GET", f"/api/v1/engagements/{eid}")
    assert eng_detail["scan_ids"] == [scan_id]


def test_rest_scan_out_of_scope_creates_no_job(api_server):
    status, eng = _request(api_server, "POST", "/api/v1/engagements", {
        "name": "lab", "scope": {"allow_hosts": ["example.com"]},
    })
    status, body = _request(api_server, "POST", "/api/v1/scans", {
        "url": "https://evil.test/", "engagement_id": eng["engagement_id"],
    })
    assert status == 403
    assert body["error"] == "scope_denied"
    assert api_server.job_manager.list_jobs() == []


def test_rest_scan_roe_denied_creates_no_job(api_server):
    status, eng = _request(api_server, "POST", "/api/v1/engagements", {
        "name": "lab", "roe": {"forbidden_actions": ["scan"]},
    })
    status, body = _request(api_server, "POST", "/api/v1/scans", {
        "url": "https://example.com/", "engagement_id": eng["engagement_id"],
    })
    assert status == 403
    assert body["error"] == "roe_denied"
    assert api_server.job_manager.list_jobs() == []


def test_rest_delete_refuses_active_engagement(api_server):
    status, eng = _request(api_server, "POST", "/api/v1/engagements", {
        "name": "lab", "mode": "auto",
    })
    eid = eng["engagement_id"]
    _request(api_server, "POST", "/api/v1/scans", {
        "url": "https://example.com/", "engagement_id": eid,
    })
    status, body = _request(api_server, "DELETE", f"/api/v1/engagements/{eid}")
    assert status == 409
    assert body["error"] == "engagement_has_active_scans"
