# -*- coding: utf-8 -*-
"""Phase 408: close the eleven measured onstart verifier-only over-claims.

Phase 391 measured; Phase 401 adjudicated the supposed evidence conflict as
false.  This round changes the product verdict using the same 15-arm corpus.
The fix is an exact measured-pair expansion, never a global onstart blacklist.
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

_BEFORE = (_ROOT / "benchmark" / "results" /
           "phase408_onstart_shapes_before_20261124.json")
_AFTER = (_ROOT / "benchmark" / "results" /
          "phase408_onstart_shapes_after_20261124.json")
_PROBE = _ROOT / "dev" / "phase408_onstart_shapes.py"
_SANDBOX = _ROOT / "xssentinel" / "core" / "sandbox.py"
_CHANGELOG = _ROOT / "CHANGELOG.md"
_OPT = _ROOT / "docs" / "OPTIMIZATION.md"
_SYNC_RAW = (_ROOT / "benchmark" / "results" /
             "phase408_full_sync_raw2_20261124.json")
_ASYNC_RAW = (_ROOT / "benchmark" / "results" /
              "phase408_full_async_batch_20261124.json")
_REPROS = (_ROOT / "benchmark" / "results" /
           "phase408_gate_repros_20261125.json")
_TOKEN = "xssv_phase408_guard"
_HEADERS = {"Content-Type": "text/html; charset=utf-8"}


def _artifact(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _rows(artifact: dict) -> dict[str, dict]:
    return {row["shape"]: row for row in artifact["rows"]}


def _verify(html: str) -> dict:
    return V.verify_semantic(html, _TOKEN, _HEADERS)


def test_before_is_the_eleven_shape_measured_baseline():
    art = _artifact(_BEFORE)
    rows = _rows(art)
    assert art["phase"] == "408" and art["snapshot"] == "before"
    assert art["tree"] == "cb31b90"
    assert art["meta"]["controls_valid"] is True
    assert art["summary"]["controls_valid"] is True
    assert art["summary"]["arms"] == len(rows) == 15
    assert len(art["summary"]["verifier_only"]) == 11
    assert art["summary"]["live"] == []
    assert art["summary"]["oracle_page_errors"] == []
    for shape in art["summary"]["verifier_only"]:
        assert rows[shape]["verifier_confirmed"] is True, shape
        assert rows[shape]["browser_dialog"] is False, shape


def test_after_closes_every_measured_noncontrol_shape():
    art = _artifact(_AFTER)
    rows = _rows(art)
    assert art["phase"] == "408" and art["snapshot"] == "after"
    assert art["tree"] == "b3a7239"
    assert art["meta"]["controls_valid"] is True
    assert art["summary"]["controls_valid"] is True
    assert art["summary"]["arms"] == len(rows) == 15
    assert art["summary"]["verifier_only"] == []
    assert art["summary"]["live"] == []
    assert art["summary"]["oracle_page_errors"] == []
    for shape, row in rows.items():
        if shape.startswith("control_"):
            continue
        assert row["browser_dialog"] is False, shape
        assert row["verifier_confirmed"] is False, shape
        assert row["sandbox_state"] == "inert", shape
        assert row["verifier_detail"].startswith("sandbox:"), shape


def test_after_browser_facts_are_identical_to_before():
    before = _rows(_artifact(_BEFORE))
    after = _rows(_artifact(_AFTER))
    assert set(before) == set(after)
    for shape in before:
        assert before[shape]["html_sha256"] == after[shape]["html_sha256"], shape
        assert before[shape]["browser_dialog"] is after[shape]["browser_dialog"], shape
        assert before[shape]["dialog_message"] == after[shape]["dialog_message"], shape
    assert after["control_positive_onerror"]["browser_dialog"] is True
    assert after["control_positive_onerror"]["verifier_confirmed"] is True
    assert after["control_negative_onclick"]["browser_dialog"] is False
    assert after["control_negative_onclick"]["verifier_confirmed"] is True


def test_pair_set_equals_the_probe_corpus_not_a_handler_blacklist():
    tree = ast.parse(_PROBE.read_text(encoding="utf-8"))
    elements = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Name) and target.id == "ELEMENTS"
                for target in node.targets):
            elements = tuple(item.value for item in node.value.elts)
    assert elements, "ELEMENTS missing: this guard matched nothing"
    assert set(elements) == set(_artifact(_BEFORE)["meta"]["elements"])
    expected = frozenset((element, "onstart") for element in elements)
    assert S.INERT_HANDLER_PAIRS == expected
    assert all(event == "onstart" for _element, event in expected)

    src = _SANDBOX.read_text(encoding="utf-8")
    fn = next(node for node in ast.parse(src).body
              if isinstance(node, ast.FunctionDef)
              and node.name == "_handler_state")
    segment = ast.get_source_segment(src, fn) or ""
    assert "if (name, ev) in INERT_HANDLER_PAIRS:" in segment
    assert "Phase 408" in segment


def test_unmeasured_elements_and_other_handlers_are_not_swept_in():
    pairs = S.INERT_HANDLER_PAIRS
    for element in ("custom-element", "video", "audio", "details"):
        assert (element, "onstart") not in pairs
        html = (f"<!doctype html><html><body><{element} "
                f"onstart=\"alert('{_TOKEN}')\">x</{element}></body></html>")
        verdict = _verify(html)
        assert verdict["confirmed"] is True, (element, verdict)
        assert verdict.get("sandbox_state") != "inert", (element, verdict)

    # Exact (element, handler) pairs must not suppress real neighbouring events.
    positive = _verify("<!doctype html><html><body>"
                       f"<img src=x onerror=\"alert('{_TOKEN}')\">"
                       "</body></html>")
    click = _verify("<!doctype html><html><body>"
                    f"<div onclick=\"alert('{_TOKEN}')\">x</div>"
                    "</body></html>")
    assert positive["confirmed"] is True, positive
    assert click["confirmed"] is True, click


def test_dispatch_and_attribute_shapes_use_the_host_element_pair():
    for html in (
        "<!doctype html><html><body>"
        f"<div marquee onstart=\"alert('{_TOKEN}')\">x</div></body></html>",
        "<!doctype html><html><body>"
        f"<div id=t onstart=\"alert('{_TOKEN}')\">x</div>"
        "<script>document.getElementById('t')"
        ".dispatchEvent(new Event('start'))</script></body></html>",
    ):
        verdict = _verify(html)
        assert verdict["confirmed"] is False, verdict
        assert verdict["sandbox_state"] == "inert", verdict


def test_full_gate_raw_failures_and_repros_reconcile_to_effective_matrix():
    """Never hide the raw red gate: replace only errored rows with real repros."""
    sync = _artifact(_SYNC_RAW)
    asynchronous = _artifact(_ASYNC_RAW)
    repro_art = _artifact(_REPROS)
    assert sync["engine"] == "sync" and asynchronous["engine"] == "async"
    assert repro_art["tree"] == asynchronous["tree"] == "b3a7239"
    assert repro_art["controls_valid"] is True
    assert len(repro_art["rows"]) == 11
    assert all(row["repro_clean"] is True for row in repro_art["rows"])
    repro = {(row["engine"], row["case_id"]): row
             for row in repro_art["rows"]}

    def cases(report):
        value = report.get("cases", report.get("rows"))
        assert value is not None, "raw report has no case rows"
        return list(value.values()) if isinstance(value, dict) else value

    def effective(report, engine):
        counts = {"TP": 0, "FP": 0, "TN": 0, "FN": 0, "SKIP": 0}
        for row in cases(report):
            verdict = row["verdict"]
            if row.get("error"):
                replacement = repro[(engine, row["case_id"])]
                assert replacement["expected_verdict"] == replacement["verdict"]
                verdict = replacement["verdict"]
            counts[verdict] += 1
        return counts

    # Raw verdicts stay visible and red; the effective matrix is reproducible.
    assert (sync["tp"], sync["fp"], sync["tn"], sync["fn"], sync["errors"]) == (
        111, 0, 79, 2, 2)
    assert effective(sync, "sync") == {
        "TP": 113, "FP": 0, "TN": 81, "FN": 0, "SKIP": 0}
    assert effective(asynchronous, "async") == {
        "TP": 107, "FP": 0, "TN": 75, "FN": 0, "SKIP": 12}
    manifest = _artifact(_ROOT / "benchmark" / "manifest.json")["cases"]
    declared_engines = {case["id"]: case.get("engines", []) for case in manifest}
    for row in cases(asynchronous):
        if row["verdict"] == "SKIP":
            assert "sync" in declared_engines[row["case_id"]]


def test_documents_close_the_conflict_and_name_the_new_round():
    changelog = _CHANGELOG.read_text(encoding="utf-8")
    optimization = _OPT.read_text(encoding="utf-8")
    assert "Phase 408" in changelog
    assert "### 8.40" in optimization
    assert "11" in changelog and "onstart" in changelog
