# -*- coding: utf-8 -*-
"""Phase 421: the hygiene channel needs ONE rule, not one per surface.

Phase 411 introduced ``category`` and the hygiene channel, and then every
reader grew its own copy: ``_cat`` in the JSON and HTML reports, ``_fcat``
in Markdown, an inline comprehension in SARIF and JUnit, a third inline copy
in the MCP scan tool -- and the REST job store simply never asked.  That is
the "a contract written twice drifts" family this project has paid for four
times already.

This file locks two things:

* the single definition (``findings.finding_category`` /
  ``split_finding_counts``), and
* the call sites.  A unit test of the function alone would stay green even
  after a surface went back to hand-rolling the comparison -- which is the
  only failure mode that actually happens.
"""
from __future__ import annotations

import os
import sqlite3

import pytest

from xssentinel.api import notifications
from xssentinel.api.jobs import Job, JobManager
from xssentinel.api.persistence import (SqliteJobStore, job_to_store_dict,
                                        store_dict_to_job)
from xssentinel.core import findings as F

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _xss(**kw):
    kw.setdefault("type", "reflected")
    kw.setdefault("severity", "high")
    return F.Finding(**kw)


def _hygiene(**kw):
    kw.setdefault("type", "trusted_types_no_policy")
    kw.setdefault("severity", "medium")
    kw.setdefault("category", F.CATEGORY_HYGIENE)
    return F.Finding(**kw)


class _ToDictOnly:
    """A finding wrapper exposing only ``to_dict()`` (the MCP payload shape)."""

    def __init__(self, d):
        self._d = d

    def to_dict(self):
        return self._d


# ---------------------------------------------------------------------------
# 1. the definition
# ---------------------------------------------------------------------------
def test_reads_findings_dicts_and_to_dict_wrappers():
    assert F.finding_category(_xss()) == F.CATEGORY_XSS
    assert F.finding_category(_hygiene()) == F.CATEGORY_HYGIENE
    assert F.finding_category({"category": "hygiene"}) == F.CATEGORY_HYGIENE
    assert (F.finding_category(_ToDictOnly({"category": "hygiene"}))
            == F.CATEGORY_HYGIENE)


def test_missing_empty_or_none_category_is_xss():
    # Phase 411: pre-411 artifacts must score exactly as they did.
    assert F.finding_category({}) == F.CATEGORY_XSS
    assert F.finding_category({"category": None}) == F.CATEGORY_XSS
    assert F.finding_category({"category": ""}) == F.CATEGORY_XSS


def test_split_counts_match_the_sequence():
    assert F.split_finding_counts([]) == (0, 0)
    assert F.split_finding_counts([_xss(), _xss()]) == (2, 0)
    assert F.split_finding_counts([_xss(), _hygiene(), _hygiene()]) == (1, 2)


# ---------------------------------------------------------------------------
# 2. REST: the gap this phase exists to close
# ---------------------------------------------------------------------------
def test_job_summary_carries_hygiene_count():
    job = Job(scan_id="s1", target_url="http://t/")
    assert job.to_summary()["hygiene_count"] == 0
    assert job.to_detail()["hygiene_count"] == 0


def test_mark_completed_splits_the_channels():
    mgr = JobManager()
    job = mgr.create("http://t/")
    mgr.mark_completed(job.scan_id, findings=[_xss().to_dict(),
                                              _xss().to_dict(),
                                              _hygiene().to_dict()])
    s = job.to_summary()
    assert s["finding_count"] == 3      # every entry -- contract unchanged
    assert s["hygiene_count"] == 1
    assert s["finding_count"] - s["hygiene_count"] == 2   # the XSS count


def test_webhook_payload_carries_hygiene_count():
    payload = notifications.WebhookNotifier._build_payload({
        "scan_id": "s1", "finding_count": 3, "hygiene_count": 1,
    })
    assert payload["hygiene_count"] == 1


# ---------------------------------------------------------------------------
# 3. persistence: the new column and the migration of an existing jobs.db
# ---------------------------------------------------------------------------
def test_store_roundtrip_keeps_hygiene_count(tmp_path):
    st = SqliteJobStore(str(tmp_path / "jobs.db"))
    try:
        job = Job(scan_id="s1", target_url="http://t/",
                  findings=[_xss().to_dict(), _hygiene().to_dict()],
                  finding_count=2, hygiene_count=1)
        st.save(job_to_store_dict(job))
        d = st.load("s1")
        assert d["hygiene_count"] == 1
        assert store_dict_to_job(d).hygiene_count == 1
    finally:
        st.close()


_OLD_SCHEMA = """
CREATE TABLE jobs (
    scan_id TEXT PRIMARY KEY, target_url TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT 'GET',
    params TEXT NOT NULL DEFAULT '{}',
    data TEXT NOT NULL DEFAULT '{}',
    options TEXT NOT NULL DEFAULT '{}',
    state TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL DEFAULT '',
    finished_at TEXT NOT NULL DEFAULT '',
    error TEXT,
    findings TEXT NOT NULL DEFAULT '[]',
    finding_count INTEGER NOT NULL DEFAULT 0,
    high_severity_count INTEGER NOT NULL DEFAULT 0,
    requests_made INTEGER NOT NULL DEFAULT 0,
    waf_name TEXT,
    coverage_summary TEXT,
    seq INTEGER NOT NULL DEFAULT 0
);
INSERT INTO jobs (scan_id, target_url, finding_count)
VALUES ('old', 'http://old/', 3);
"""


def test_existing_database_gains_the_column(tmp_path):
    """A jobs.db written before Phase 421 must open, keep its rows, and read
    ``hygiene_count`` as 0 -- not crash on a missing column."""
    path = str(tmp_path / "old.db")
    conn = sqlite3.connect(path)
    conn.executescript(_OLD_SCHEMA)
    conn.commit()
    conn.close()

    st = SqliteJobStore(path)
    try:
        d = st.load("old")
        assert d is not None
        assert d["finding_count"] == 3     # old row intact
        assert d["hygiene_count"] == 0     # column added with the default
    finally:
        st.close()

    # idempotent: reopening must not try to add the column a second time
    st2 = SqliteJobStore(path)
    try:
        assert st2.load("old")["hygiene_count"] == 0
    finally:
        st2.close()


# ---------------------------------------------------------------------------
# 4. the call sites -- this is the half that rots
# ---------------------------------------------------------------------------
_SURFACES = (
    "xssentinel/core/report/structured.py",
    "xssentinel/core/report/html.py",
    "xssentinel/core/report/markdown.py",
    "xssentinel/core/report/junit.py",
    "xssentinel/core/report/sarif.py",
    "xssentinel/api/mcp_server.py",
    "xssentinel/api/jobs.py",
)


@pytest.mark.parametrize("rel", _SURFACES)
def test_surface_uses_the_shared_rule(rel):
    with open(os.path.join(_ROOT, rel), encoding="utf-8") as fh:
        src = fh.read()
    assert ("finding_category" in src) or ("split_finding_counts" in src), (
        f"{rel} 不再引用统一判定 -- 它多半又抄了一份自己的规则")
    for hand_rolled in ('== "hygiene"', '!= "hygiene"', 'get("category"'):
        assert hand_rolled not in src, (
            f"{rel} 又手写了 {hand_rolled!r};请改用 findings.finding_category")


def test_the_rule_is_defined_exactly_once():
    """Only findings.py may define it.  A second ``def finding_category``
    anywhere in the package is the copy that will drift."""
    hits = []
    for dirpath, _dirnames, filenames in os.walk(
            os.path.join(_ROOT, "xssentinel")):
        for name in filenames:
            if not name.endswith(".py"):
                continue
            p = os.path.join(dirpath, name)
            with open(p, encoding="utf-8") as fh:
                if "def finding_category" in fh.read():
                    hits.append(os.path.relpath(p, _ROOT).replace("\\", "/"))
    assert hits == ["xssentinel/core/findings.py"], hits
