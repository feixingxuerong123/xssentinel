# -*- coding: utf-8 -*-
"""Phase 391: pin the historical fact table and Phase 408's later repair.

The fact table says: in bare HTML, Chromium 148 does not execute ``onstart``
on ANY measured element (including Phase 362's ``<div marquee onstart>`),
even when a ``start`` event is dispatched by hand.  Phase 391 deliberately
left the product unchanged while the apparent XSSMaze conflict was open.
Phase 401 adjudicated that conflict as false; Phase 408 then repaired all
eleven shapes.  This file keeps the original measurements immutable while
allowing the new product contract in `test_phase408_onstart_pairs.py`.
"""
from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_ROOT))

from xssentinel.core import sandbox as S  # noqa: E402
from xssentinel.core import verifier as V  # noqa: E402

_ART = (_ROOT / "benchmark" / "results" /
        "phase391_onstart_shapes_20261114.json")
_PROBE = _ROOT / "dev" / "phase391_onstart_shapes.py"
_OPT = _ROOT / "docs" / "OPTIMIZATION.md"
_CHANGELOG = _ROOT / "CHANGELOG.md"

_ELEMENTS = ("marquee", "div", "span", "p", "section", "a", "img", "svg",
             "table", "input")
_VERIFIER_ONLY = frozenset({
    "<div onstart>", "<span onstart>", "<p onstart>",
    "<section onstart>", "<a onstart>", "<img onstart>", "<svg onstart>",
    "<table onstart>", "<input onstart>", "<div marquee onstart>",
    "<div onstart + dispatch start>",
})
_TOKEN = "xssv_p391"
_HEADERS = {"Content-Type": "text/html; charset=utf-8"}


def _art() -> dict:
    return json.loads(_ART.read_text(encoding="utf-8"))


def _rows() -> dict:
    return {r["shape"]: r for r in _art()["rows"]}


def test_controls_and_baseline_are_measured():
    art = _art()
    rows = _rows()
    assert art["meta"]["controls_valid"] is True
    assert art["summary"]["controls_valid"] is True
    assert art["summary"]["arms"] == len(art["rows"]) == 15, (
        "the summary no longer describes the rows -- a fact table whose "
        "counts drifted is not evidence")
    assert rows["control_positive_onerror"]["browser_dialog"] is True
    assert rows["control_negative_onclick"]["browser_dialog"] is False
    assert rows["<marquee onstart>"]["browser_dialog"] is False
    assert rows["<marquee onstart>"]["verifier_confirmed"] is False
    assert rows["<marquee onstart + start()>"]["browser_dialog"] is False
    assert art["summary"]["live"] == []


def test_every_measured_onstart_shape_is_verifier_only():
    art = _art()
    rows = _rows()
    for shape in sorted(_VERIFIER_ONLY):
        assert shape in rows, shape
        assert rows[shape]["verifier_confirmed"] is True, shape
        assert rows[shape]["browser_dialog"] is False, shape
    assert set(art["summary"]["verifier_only"]) == _VERIFIER_ONLY, (
        "the summary's verifier_only set no longer matches the measured "
        "shapes -- re-run the probe instead of editing the list")
    assert len(_VERIFIER_ONLY) == 11


def test_shapes_come_from_the_probe_scripts_own_corpus():
    """AST, not a hand-typed list: guard against 'measured what I wrote'."""
    art = _art()
    rows = _rows()
    tree = ast.parse(_PROBE.read_text(encoding="utf-8"))
    corpus = None
    for node in tree.body:
        if isinstance(node, ast.Assign) \
                and any(isinstance(t, ast.Name) and t.id == "ELEMENTS"
                        for t in node.targets):
            corpus = [e.value for e in node.value.elts]
    assert corpus, "ELEMENTS not found in the probe -- guard matched nothing"
    assert tuple(corpus) == _ELEMENTS == tuple(art["meta"]["elements"])
    for el in corpus:
        assert f"<{el} onstart>" in rows, el


def test_phase391_boundary_was_historical_and_phase408_closed_it():
    """The old narrow pair was a dated decision, not a permanent exemption."""
    assert S.INERT_HANDLER_PAIRS != frozenset({("marquee", "onstart")})
    html = ("<!doctype html><html><body>"
            f"<div marquee onstart=\"alert('{_TOKEN}')\">x</div>"
            "</body></html>")
    v = V.verify_semantic(html, _TOKEN, _HEADERS)
    assert v["confirmed"] is False, v
    assert "Phase 408" in _CHANGELOG.read_text(encoding="utf-8")


def test_documents_keep_the_historical_conflict_and_its_resolution():
    opt = _OPT.read_text(encoding="utf-8")
    changelog = _CHANGELOG.read_text(encoding="utf-8")
    assert "Phase 391" in opt and "Phase 401" in opt
    assert "XSSMaze" in opt and "证据冲突未定谳" in opt, (
        "the historical conflict record must remain; Phase 408 closes it later")
    assert "Phase 408" in changelog
