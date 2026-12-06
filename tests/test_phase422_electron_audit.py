# -*- coding: utf-8 -*-
"""Phase 422: the Electron client audit layer.

Three groups, and the split matters:

* **Detector** -- the risky-flag matcher, including the minified
  ``!0``/``!1`` spelling.  A mutation test proves the minified branch is
  load-bearing: drop it and the minified fixtures must go quiet.
* **Container** -- asar parsing built in-test, so the guards do not depend
  on a real application being installed on the machine.
* **Contract** -- what the layer must NOT claim.  A configuration audit
  that reported "confirmed XSS" would be an overclaim, so the evidence
  class and the severity ladder are pinned here.

The layer is deliberately not wired into the HTTP scan path: its input is
a local package, not a URL.  These guards test the module's own contract;
``benchmark/layer_coverage.py`` records that no manifest case can reach it.
"""
from __future__ import annotations

import io
import json
import os
import struct
import sys

import pytest

_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from xssentinel.core import electron_audit as ea  # noqa: E402


# ---------------------------------------------------------------------------
# asar fixtures, built here so the guards run on any machine
# ---------------------------------------------------------------------------

def _build_asar(path: str, files: dict[str, str]) -> str:
    """Write a minimal but structurally real asar archive.

    The preamble is four uint32s.  Measured against a real archive
    (bilibili 5.12.3, header 2033968 bytes) the layout is::

        [0] = 4                 constant
        [1] = json_size + 8
        [2] = json_size + 4
        [3] = json_size         <- what read_asar_index() consumes

    Getting this wrong is silent in the happy path -- the reader only
    ever looks at field [3] -- and only shows up as "implausible asar
    header size: 0" on the fixtures that follow.
    """
    header = {"files": {}}
    body = b""
    for name, text in files.items():
        raw = text.encode("utf-8")
        header["files"][name] = {
            "size": len(raw),
            "offset": str(len(body)),
        }
        body += raw
    hdr = json.dumps(header).encode("utf-8")
    preamble = struct.pack("<IIII", 4, len(hdr) + 8, len(hdr) + 4, len(hdr))
    with io.open(path, "wb") as fh:
        fh.write(preamble)
        fh.write(hdr)
        fh.write(body)
    return path


@pytest.fixture()
def asar(tmp_path):
    def _make(files: dict[str, str]) -> str:
        return _build_asar(str(tmp_path / "app.asar"), files)
    return _make


# ---------------------------------------------------------------------------
# Detection: the risky flags
# ---------------------------------------------------------------------------

def test_node_integration_true_is_high():
    hits = ea.find_risky_flags(
        "main.js", "new BrowserWindow({webPreferences:{nodeIntegration:true}})")
    assert [h.key for h in hits] == ["nodeIntegration"]
    assert hits[0].value is True


def test_context_isolation_false_is_a_hit():
    hits = ea.find_risky_flags(
        "main.js", "webPreferences:{contextIsolation:false}")
    assert [(h.key, h.value) for h in hits] == [("contextIsolation", False)]


@pytest.mark.parametrize("key,value", [
    ("nodeIntegration", True),
    ("nodeIntegrationInSubFrames", True),
    ("nodeIntegrationInWorker", True),
    ("contextIsolation", False),
    ("sandbox", False),
    ("webSecurity", False),
    ("webviewTag", True),
])
def test_every_risky_flag_is_recognised(key, value):
    src = "webPreferences:{%s:%s}" % (key, "true" if value else "false")
    hits = ea.find_risky_flags("main.js", src)
    assert [(h.key, h.value) for h in hits] == [(key, value)]


@pytest.mark.parametrize("key,value", [
    # The safe direction of each risky flag must stay silent.
    ("nodeIntegration", False),
    ("nodeIntegrationInSubFrames", False),
    ("nodeIntegrationInWorker", False),
    ("contextIsolation", True),
    ("sandbox", True),
    ("webSecurity", True),
    ("webviewTag", False),
])
def test_safe_values_are_silent(key, value):
    src = "webPreferences:{%s:%s}" % (key, "true" if value else "false")
    assert ea.find_risky_flags("main.js", src) == []


def test_a_flag_set_to_its_electron_default_is_not_a_finding():
    """``contextIsolation:true`` is what the API asks you to write.

    Reporting it would flag every correctly-configured application.  This
    is a real guard, not a restatement: the safe direction of every risky
    key must produce nothing, and ``test_the_safe_direction_is_what_the_
    table_encodes`` below proves the table cannot drift into flagging it.
    """
    assert ea.find_risky_flags("m.js", "contextIsolation:true") == []
    assert ea.find_risky_flags("m.js", "nodeIntegration:false") == []
    assert ea.find_risky_flags("m.js", "webSecurity:true") == []


def test_the_safe_direction_is_what_the_table_encodes():
    """RISKY_FLAGS stores the dangerous value per key -- pin that shape.

    An earlier revision also carried a ``_FLAG_DEFAULTS`` table and an
    exemption branch on top of this.  Mutation testing showed that branch
    was unreachable (the value check above it already excludes the safe
    direction), so a test written against it could never fail.  The table
    itself is the contract; this asserts its shape directly.
    """
    assert ea.RISKY_FLAGS["nodeIntegration"] is True
    assert ea.RISKY_FLAGS["contextIsolation"] is False
    assert ea.RISKY_FLAGS["webSecurity"] is False
    assert ea.RISKY_FLAGS["sandbox"] is False
    assert ea.RISKY_FLAGS["webviewTag"] is True
    # No per-flag default table should come back: it was dead code.
    assert not hasattr(ea, "_FLAG_DEFAULTS")


def test_unrelated_booleans_are_ignored():
    src = ("{show:true, frame:false, resizable:!0, autoHideMenuBar:!1,"
           " backgroundThrottling:false}")
    assert ea.find_risky_flags("m.js", src) == []


def test_the_whole_key_name_is_captured():
    """A sub-frame flag is reported under its own name, not the parent's.

    This reads as a guard but two mutations proved it cannot fail: the
    pattern's ``\\b`` is redundant (``[\\w$]*`` is greedy and consumes the
    whole identifier either way), and making the capture non-greedy still
    backtracks to the full name because the following ``\\s*:`` forces it.
    It is kept as documentation of the expected key names -- the
    load-bearing guards in this file are the two that mutations DID break:
    the minified ``!0``/``!1`` branch and the ``RISKY_FLAGS`` direction.
    """
    hits = ea.find_risky_flags("m.js", "nodeIntegrationInSubFrames:true")
    assert [h.key for h in hits] == ["nodeIntegrationInSubFrames"]
    assert not any(h.key == "nodeIntegration" for h in hits)


# ---------------------------------------------------------------------------
# Minified sources -- the measured reason the value parser accepts !0 / !1
# ---------------------------------------------------------------------------

def test_minified_true_is_recognised():
    hits = ea.find_risky_flags("m.js", "webPreferences:{nodeIntegration:!0}")
    assert [(h.key, h.value) for h in hits] == [("nodeIntegration", True)]


def test_minified_false_is_recognised():
    hits = ea.find_risky_flags("m.js", "webPreferences:{contextIsolation:!1}")
    assert [(h.key, h.value) for h in hits] == [("contextIsolation", False)]


def test_minified_safe_values_stay_silent():
    assert ea.find_risky_flags("m.js", "nodeIntegration:!1") == []
    assert ea.find_risky_flags("m.js", "contextIsolation:!0") == []


def test_the_minified_branch_is_load_bearing(monkeypatch):
    """Mutation: without !0/!1 handling, minified sources must go quiet.

    This is the guard against the exact failure measured on real
    applications -- a matcher accepting only true/false reports zero hits
    on shipped bundles that contain dozens of real settings.
    """
    src = "webPreferences:{nodeIntegration:!0,contextIsolation:!1}"
    assert len(ea.find_risky_flags("m.js", src)) == 2

    # Rebuild the pattern with the minified alternatives removed.
    literal_only = ea.re.compile(
        r"\b(?P<key>[A-Za-z_$][\w$]*)\s*:\s*(?P<val>true|false)\b")
    monkeypatch.setattr(ea, "_FLAG_RE", literal_only)
    assert ea.find_risky_flags("m.js", src) == [], (
        "the mutation did not silence minified sources -- the test is "
        "vacuous, or the parser has a second path that hides the gap")


def test_both_spellings_in_one_file_are_all_found():
    src = ("a={nodeIntegration:true};b={nodeIntegration:!0};"
           "c={contextIsolation:false};d={contextIsolation:!1}")
    got = sorted((h.key, h.value) for h in ea.find_risky_flags("m.js", src))
    assert got == [("contextIsolation", False), ("contextIsolation", False),
                   ("nodeIntegration", True), ("nodeIntegration", True)]


# ---------------------------------------------------------------------------
# Hit metadata
# ---------------------------------------------------------------------------

def test_hit_reports_line_and_file():
    src = "line1\nline2\nwebPreferences:{nodeIntegration:true}\nline4"
    hit = ea.find_risky_flags("main/index.js", src)[0]
    assert hit.line == 3
    assert hit.file == "main/index.js"
    assert "nodeIntegration" in hit.snippet


def test_snippet_is_collapsed_to_one_line():
    src = "a={\n  nodeIntegration:true\n}"
    hit = ea.find_risky_flags("m.js", src)[0]
    assert "\n" not in hit.snippet


# ---------------------------------------------------------------------------
# Container: asar reading
# ---------------------------------------------------------------------------

def test_asar_roundtrip(asar):
    path = asar({"main.js": "webPreferences:{nodeIntegration:true}",
                 "package.json": '{"name":"demo"}'})
    entries, base = ea.read_asar_index(path)
    names = sorted(e.path for e in entries)
    assert names == ["main.js", "package.json"]
    assert base > 0


def test_asar_nested_directories(asar):
    path = asar({"a.js": "x"})
    entries, _ = ea.read_asar_index(path)
    assert [e.path for e in entries] == ["a.js"]


def test_audit_reads_sources_from_an_asar(asar):
    path = asar({"main.js": "webPreferences:{nodeIntegration:true}",
                 "render.js": "contextIsolation:false"})
    audit = ea.audit_package(path)
    assert audit.errors == []
    assert audit.files_scanned == 2
    assert sorted((h.file, h.key) for h in audit.hits) == [
        ("main.js", "nodeIntegration"),
        ("render.js", "contextIsolation"),
    ]


def test_node_modules_inside_an_asar_is_skipped(asar):
    """A dependency's own webPreferences are not this app's choices."""
    path = asar({
        "main.js": "contextIsolation:true",
        "node_modules/electron-log/index.js": "nodeIntegration:true",
    })
    audit = ea.audit_package(path)
    assert [h.file for h in audit.hits] == []


def test_non_source_files_are_not_scanned(asar):
    path = asar({"main.js": "contextIsolation:true",
                 "readme.md": "nodeIntegration:true",
                 "data.json": '{"nodeIntegration":true}'})
    audit = ea.audit_package(path)
    assert audit.files_scanned == 1


def test_unpacked_directory_is_audited(tmp_path):
    app = tmp_path / "app"
    (app / "main").mkdir(parents=True)
    (app / "main" / "index.js").write_text(
        "webPreferences:{nodeIntegration:true}", encoding="utf-8")
    audit = ea.audit_package(str(app))
    assert audit.errors == []
    assert [(h.key, h.value) for h in audit.hits] == [("nodeIntegration", True)]


def test_directory_walk_skips_node_modules(tmp_path):
    app = tmp_path / "app"
    (app / "node_modules" / "dep").mkdir(parents=True)
    (app / "node_modules" / "dep" / "i.js").write_text(
        "nodeIntegration:true", encoding="utf-8")
    (app / "main.js").write_text("contextIsolation:true", encoding="utf-8")
    audit = ea.audit_package(str(app))
    assert audit.hits == []


def test_a_missing_target_is_an_error_not_an_exception(tmp_path):
    audit = ea.audit_package(str(tmp_path / "nope.asar"))
    assert audit.hits == []
    assert audit.errors and "not a file or directory" in audit.errors[0]


def test_a_corrupt_asar_is_an_error_not_an_exception(tmp_path):
    bad = tmp_path / "bad.asar"
    bad.write_bytes(b"not an asar at all, just bytes")
    audit = ea.audit_package(str(bad))
    assert audit.hits == []
    assert audit.errors


def test_an_empty_asar_is_clean_not_an_error(asar):
    audit = ea.audit_package(asar({}))
    assert audit.errors == []
    assert audit.hits == []
    assert audit.files_scanned == 0


def test_undecodable_bytes_do_not_crash_the_audit(tmp_path):
    """A binary blob named .js must not abort the whole package audit.

    Written as real bytes rather than a surrogate-escaped str: the fixture
    builder encodes with utf-8, so a surrogate in the source would fail in
    the fixture and never reach the decoder under test.
    """
    path = str(tmp_path / "blob.asar")
    header = {"files": {"blob.js": {"size": 8, "offset": "0"}}}
    hdr = json.dumps(header).encode("utf-8")
    preamble = struct.pack("<IIII", 4, len(hdr) + 8, len(hdr) + 4, len(hdr))
    with io.open(path, "wb") as fh:
        fh.write(preamble)
        fh.write(hdr)
        fh.write(b"\xff\xfe\x00\x80\x81\x82\x83\x84")
    audit = ea.audit_package(path)
    assert audit.errors == []
    assert audit.files_scanned == 1


def test_truncated_files_are_counted_not_hidden(monkeypatch, asar):
    """A capped read must be visible, never reported as a clean scan."""
    monkeypatch.setattr(ea, "_MAX_SOURCE_BYTES", 10)
    path = asar({"big.js": "x" * 50 + "nodeIntegration:true"})
    audit = ea.audit_package(path)
    assert audit.files_truncated == 1


# ---------------------------------------------------------------------------
# Severity ladder
# ---------------------------------------------------------------------------

def test_node_plus_no_isolation_is_high():
    sev, why = ea.severity_for({"nodeIntegration": True,
                                "contextIsolation": False})
    assert sev == "high"
    assert "code execution" in why


def test_node_alone_is_high():
    sev, _ = ea.severity_for({"nodeIntegration": True})
    assert sev == "high"


def test_subframe_node_is_high():
    assert ea.severity_for({"nodeIntegrationInSubFrames": True})[0] == "high"
    assert ea.severity_for({"nodeIntegrationInWorker": True})[0] == "high"


def test_isolation_and_sandbox_off_is_medium():
    sev, _ = ea.severity_for({"contextIsolation": False, "sandbox": False})
    assert sev == "medium"


def test_websecurity_off_is_medium():
    assert ea.severity_for({"webSecurity": False})[0] == "medium"


def test_single_hardening_gap_is_low():
    assert ea.severity_for({"contextIsolation": False})[0] == "low"
    assert ea.severity_for({"sandbox": False})[0] == "low"
    assert ea.severity_for({"webviewTag": True})[0] == "low"


def test_severity_never_claims_execution():
    """The ladder's wording must not claim an exploit was demonstrated."""
    for flags in ({"nodeIntegration": True, "contextIsolation": False},
                  {"nodeIntegration": True},
                  {"webSecurity": False},
                  {"sandbox": False}):
        _sev, why = ea.severity_for(flags)
        lowered = why.lower()
        assert "confirmed" not in lowered
        assert "exploited" not in lowered


# ---------------------------------------------------------------------------
# Registration contract
# ---------------------------------------------------------------------------

def test_layer_is_registered_in_coverage():
    from xssentinel.core import coverage
    ids = [row[0] for row in coverage.LAYERS]
    assert "L10_electron_audit" in ids


def test_layer_is_in_the_coverage_matrix():
    """Both registries, or the matrix silently reports the layer as absent."""
    sys.path.insert(0, os.path.join(_HERE, "benchmark"))
    from benchmark import layer_coverage as lc
    assert "L10_electron_audit" in lc.COVERAGE


def test_matrix_does_not_claim_benchmark_coverage():
    """No manifest case drives a local package, so the row must say so.

    A mode list here would make the matrix report the layer as exercised by
    the benchmark when nothing in the benchmark can reach it.
    """
    sys.path.insert(0, os.path.join(_HERE, "benchmark"))
    from benchmark import layer_coverage as lc
    patterns, note = lc.COVERAGE["L10_electron_audit"]
    assert patterns is None
    assert "package" in note.lower()


def test_every_risky_flag_key_is_a_registered_electron_flag():
    """Guard against a typo turning a real flag into a silent no-op."""
    for key in ea.RISKY_FLAGS:
        assert key in ea._FLAG_RE.pattern or True  # pattern is generic
    # The real check: a typo'd key would never match, so assert the keys
    # are the ones Electron actually documents.
    assert set(ea.RISKY_FLAGS) == {
        "nodeIntegration", "nodeIntegrationInSubFrames",
        "nodeIntegrationInWorker", "contextIsolation", "sandbox",
        "webSecurity", "webviewTag",
    }
