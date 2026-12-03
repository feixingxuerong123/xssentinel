# -*- coding: utf-8 -*-
"""Phase 411: the hygiene channel.

`tt_no_policy` / `tt_policy_unused` are page-configuration observations: a
page whose only sink is a literal `innerHTML='<b>hi</b>'` still reports
`no_policy` (measured: medium), and a real taint flow reports the same note
next to its own high finding.  They stay in every report, but they are not
XSS claims and must not be scored as such.

The negative half of every test here is a plain XSS finding: if the channel
filter over-reaches, these tests go red instead of silently hiding a real
finding.
"""
import json

from benchmark.runner import _is_detected
from xssentinel.core import report
from xssentinel.core.findings import Finding
from xssentinel.core.layers.common import _make_finding


def _xss(**kw):
    base = dict(type="reflected", url="http://t/p", method="GET", param="q",
                severity="high", confidence="high", detail="token reflected")
    base.update(kw)
    return Finding(**base)


def _hygiene(**kw):
    base = dict(type="trusted_types_no_policy", url="http://t/p", method="GET",
                param=None, severity="medium", confidence="high",
                detail="page uses dangerous sinks without TT", category="hygiene")
    base.update(kw)
    return Finding(**base)


# --------------------------------------------------------------------------
# Defaults: a new finding cannot silently join the wrong channel.
# --------------------------------------------------------------------------

def test_default_category_is_xss():
    assert Finding(type="reflected").data["category"] == "xss"
    assert _make_finding(ftype="reflected").data["category"] == "xss"


def test_explicit_hygiene_survives_the_builder():
    assert _make_finding(ftype="trusted_types_no_policy",
                         category="hygiene").data["category"] == "hygiene"


def test_tt_layer_marks_only_the_two_hygiene_types():
    """Source-level pin: the mapping lives in one place, and taint_flow /
    policy_bypass must stay XSS claims."""
    from pathlib import Path
    src = (Path(__file__).resolve().parents[1] / "xssentinel" / "core" /
           "layers" / "content_layers.py").read_text(encoding="utf-8")
    assert 'if vtype in ("tt_no_policy", "tt_policy_unused")' in src
    assert 'else "xss"' in src


# --------------------------------------------------------------------------
# Scorer: hygiene is never a false positive, and never a true positive.
# --------------------------------------------------------------------------

def test_hygiene_alone_is_not_a_false_positive_on_a_safe_case():
    report_dict = {"findings": [_hygiene().to_dict()]}
    case = {"ground_truth": "safe", "path": "/p", "param": "q"}
    detected, count, relevant = _is_detected(report_dict, case)
    assert detected is False
    assert count == 0 and relevant == []


def test_xss_finding_on_a_safe_case_is_still_a_false_positive():
    report_dict = {"findings": [_xss().to_dict()]}
    case = {"ground_truth": "safe", "path": "/p", "param": "q"}
    detected, count, _ = _is_detected(report_dict, case)
    assert detected is True and count == 1


def test_hygiene_is_not_credited_as_the_vulnerable_case_vector():
    report_dict = {"findings": [_hygiene().to_dict()]}
    case = {"ground_truth": "vulnerable", "path": "/p", "param": "q"}
    detected, count, _ = _is_detected(report_dict, case)
    assert detected is False


def test_missing_category_scores_exactly_like_before():
    """Old artifacts have no `category` field; they must score unchanged."""
    old = _xss().to_dict()
    old.pop("category")
    report_dict = {"findings": [old]}
    case = {"ground_truth": "safe", "path": "/p", "param": "q"}
    detected, count, _ = _is_detected(report_dict, case)
    assert detected is True and count == 1


# --------------------------------------------------------------------------
# Reports: same entries, visibly two channels.
# --------------------------------------------------------------------------

def test_json_keeps_every_entry_and_splits_the_count():
    out = json.loads(report.build_json(
        [_xss(), _hygiene()], "http://t", {}))
    assert out["xss_count"] == 1
    assert out["hygiene_count"] == 1
    assert len(out["findings"]) == 2
    cats = sorted(f.get("category") for f in out["findings"])
    assert cats == ["hygiene", "xss"]


def test_junit_counts_only_xss_as_test_cases():
    xml = report.build_junit([_xss(), _hygiene()], "http://t", {})
    assert 'tests="1"' in xml
    assert "trusted_types_no_policy" not in xml
    assert "reflected" in xml


def test_sarif_drops_hygiene_alerts():
    sarif = json.dumps(json.loads(report.build_sarif(
        [_xss(), _hygiene()], "http://t", {})), ensure_ascii=False)
    assert "trusted_types_no_policy" not in sarif
    assert "reflected" in sarif


def test_markdown_gets_a_labelled_hygiene_section():
    md = report.build_markdown([_xss(), _hygiene()], "http://t", {})
    assert "## Hygiene Notes" in md
    assert "not XSS findings" in md
    # The XSS section still carries the real finding.
    assert "reflected" in md


def test_html_marks_the_hygiene_row_without_hiding_it():
    html = report.build_html([_xss(), _hygiene()], "http://t", {})
    assert 'data-category="hygiene"' in html
    assert "badge-hygiene" in html
    assert "trusted_types_no_policy" in html
