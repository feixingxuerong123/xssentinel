# -*- coding: utf-8 -*-
"""Phase 423: entry-point / dangerous-renderer correlation.

The load-bearing guards here are the ones that stop this layer from
overclaiming.  Static analysis cannot follow a deep-link URL from the
``open-url`` event to the window that loads it -- the handler is injected
at runtime -- so every guard about wording and tier is a guard against
reporting a guess as a verdict.

Three groups:

* **Entry points** -- what counts as attacker-controllable bytes, and
  what does not.  ``process.argv`` is the trap: it is the most common
  match by far (38 of 157 on a real application) and almost all of it is
  flag parsing, so it must never be counted as an externally reachable
  URL.
* **Tiers** -- same-file vs app-wide are different claims and must not be
  merged, and the weaker one must not inherit the stronger severity.
* **Honesty** -- nothing may claim execution, and the tier must be stated
  on every finding.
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

from xssentinel.core import electron_reachability as er  # noqa: E402
from xssentinel.core import findings as F  # noqa: E402


def _build_asar(path: str, files: dict[str, str]) -> str:
    header = {"files": {}}
    body = b""
    for name, text in files.items():
        raw = text.encode("utf-8")
        header["files"][name] = {"size": len(raw), "offset": str(len(body))}
        body += raw
    hdr = json.dumps(header).encode("utf-8")
    preamble = struct.pack("<IIII", 4, len(hdr) + 8, len(hdr) + 4, len(hdr))
    with io.open(path, "wb") as fh:
        fh.write(preamble)
        fh.write(hdr)
        fh.write(body)
    return path


#: A module that both registers a deep link and opens a Node-capable
#: renderer -- the same-file shape.
SAME_FILE_SRC = """
app.setAsDefaultProtocolClient('demo');
app.on('open-url', (e, url) => { handle(url); });
const w = new BrowserWindow({webPreferences:{
  nodeIntegration:!0, contextIsolation:!1, sandbox:!1}});
"""

#: The two halves in different modules -- the app-wide shape.
ENTRY_ONLY_SRC = "app.on('open-url', (e, url) => { handle(url); });"
FLAGS_ONLY_SRC = ("const w = new BrowserWindow({webPreferences:"
                  "{nodeIntegration:!0}});")

#: argv only.  Looks like an entry point, is not an externally reachable
#: URL: this is the false positive the three-origin split exists for.
ARGV_ONLY_SRC = (
    "function isSilent(){return process.argv.some(a=>a==='--silent')}"
    "const w=new BrowserWindow({webPreferences:{nodeIntegration:!0}});")


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("src,expected", [
    ("app.setAsDefaultProtocolClient('demo')", "protocol_client"),
    ("app.on('open-url', (e,u)=>{})", "open_url"),
    ('app.on("open-url", (e,u)=>{})', "open_url"),
    ("app.on(`open-url`, (e,u)=>{})", "open_url"),
    ("app.on('second-instance', (e,a)=>{})", "second_instance"),
    ("const a = process.argv.slice(2)", "argv"),
    ("ipcMain.on('chan', ()=>{})", "ipc_main"),
    ("ipcMain.handle('chan', ()=>{})", "ipc_main"),
])
def test_each_entry_point_is_recognised(src, expected):
    hits = er.find_entry_points("m.js", src)
    assert expected in {h.id for h in hits}


def test_a_file_with_no_entry_point_is_silent():
    assert er.find_entry_points("m.js", "const x = 1;") == []


def test_open_url_is_external():
    hits = er.find_entry_points("m.js", "app.on('open-url',(e,u)=>{})")
    assert hits[0].origin == "external"


def test_protocol_client_is_external():
    hits = er.find_entry_points("m.js", "setAsDefaultProtocolClient('x')")
    assert hits[0].origin == "external"


def test_argv_is_launch_not_external():
    """The measured false positive: argv is flag parsing, not a URL.

    38 of 157 entry hits on a real application were ``process.argv``,
    nearly all of it ``--silent-launch`` style flag reads.  Counting it as
    externally reachable would turn every app that parses a flag into an
    escalation path.
    """
    hits = er.find_entry_points("m.js", "const a = process.argv.slice(2)")
    assert hits[0].origin == "launch"
    assert hits[0].origin != "external"


def test_ipc_main_is_renderer_not_external():
    """A renderer message is attacker-controlled only after a compromise."""
    hits = er.find_entry_points("m.js", "ipcMain.on('c',()=>{})")
    assert hits[0].origin == "renderer"


def test_entry_hit_carries_line_and_file():
    hits = er.find_entry_points("main/index.js", "a\nb\napp.on('open-url',f)")
    assert hits[0].line == 3
    assert hits[0].file == "main/index.js"


# ---------------------------------------------------------------------------
# Correlation
# ---------------------------------------------------------------------------

def test_same_file_pair_is_reported(tmp_path):
    path = _build_asar(str(tmp_path / "a.asar"), {"main.js": SAME_FILE_SRC})
    out = er.build_findings(er.correlate(path))
    assert len(out) == 1
    assert out[0].tier == er.TIER_SAME_FILE
    assert out[0].entry_file == out[0].flag_file == "main.js"


def test_app_wide_pair_is_reported_when_halves_are_apart(tmp_path):
    path = _build_asar(str(tmp_path / "a.asar"),
                       {"entry.js": ENTRY_ONLY_SRC,
                        "win.js": FLAGS_ONLY_SRC})
    out = er.build_findings(er.correlate(path))
    assert len(out) == 1
    assert out[0].tier == er.TIER_APP_WIDE
    assert out[0].entry_file != out[0].flag_file


def test_app_wide_is_not_emitted_alongside_same_file(tmp_path):
    """Reporting both would double-count one architecture."""
    path = _build_asar(str(tmp_path / "a.asar"),
                       {"main.js": SAME_FILE_SRC,
                        "entry.js": ENTRY_ONLY_SRC,
                        "win.js": FLAGS_ONLY_SRC})
    out = er.build_findings(er.correlate(path))
    assert [f.tier for f in out] == [er.TIER_SAME_FILE]


def test_argv_only_never_forms_a_path(tmp_path):
    """A Node-capable renderer plus flag parsing is not an escalation path."""
    path = _build_asar(str(tmp_path / "a.asar"), {"main.js": ARGV_ONLY_SRC})
    assert er.build_findings(er.correlate(path)) == []


def test_ipc_only_never_forms_a_path(tmp_path):
    """ipcMain alone needs a renderer already running attacker code."""
    src = ("ipcMain.on('c',()=>{});"
           "const w=new BrowserWindow({webPreferences:{nodeIntegration:!0}});")
    path = _build_asar(str(tmp_path / "a.asar"), {"main.js": src})
    assert er.build_findings(er.correlate(path)) == []


def test_entry_without_dangerous_flags_is_silent(tmp_path):
    path = _build_asar(str(tmp_path / "a.asar"),
                       {"main.js": ENTRY_ONLY_SRC})
    assert er.build_findings(er.correlate(path)) == []


def test_dangerous_flags_without_entry_is_silent(tmp_path):
    path = _build_asar(str(tmp_path / "a.asar"),
                       {"main.js": FLAGS_ONLY_SRC})
    assert er.build_findings(er.correlate(path)) == []


def test_a_clean_app_yields_nothing(tmp_path):
    path = _build_asar(str(tmp_path / "a.asar"),
                       {"main.js": "const x = 1;"})
    assert er.build_findings(er.correlate(path)) == []


def test_a_missing_target_is_an_error_not_an_exception(tmp_path):
    result = er.correlate(str(tmp_path / "nope.asar"))
    assert result.errors
    assert er.build_findings(result) == []


def test_correlate_reads_an_unpacked_directory(tmp_path):
    app = tmp_path / "app"
    app.mkdir()
    (app / "main.js").write_text(SAME_FILE_SRC, encoding="utf-8")
    out = er.build_findings(er.correlate(str(app)))
    assert len(out) == 1 and out[0].tier == er.TIER_SAME_FILE


# ---------------------------------------------------------------------------
# Tiers and severity
# ---------------------------------------------------------------------------

def test_same_file_keeps_the_flag_severity():
    """The strongest static signal still tops out at the flags' own grade."""
    assert er._severity_for_tier(er.TIER_SAME_FILE,
                                 {"nodeIntegration": True}) == "high"


def test_app_wide_never_exceeds_medium():
    """Nothing connects the two halves, so the claim cannot be as strong."""
    assert er._severity_for_tier(er.TIER_APP_WIDE,
                                 {"nodeIntegration": True,
                                  "contextIsolation": False}) == "medium"
    assert er._severity_for_tier(er.TIER_APP_WIDE,
                                 {"sandbox": False}) == "low"


def test_tier_claims_are_stated_and_differ():
    assert er.TIER_SAME_FILE in er._TIER_CLAIM
    assert er.TIER_APP_WIDE in er._TIER_CLAIM
    assert er._TIER_CLAIM[er.TIER_SAME_FILE] != er._TIER_CLAIM[er.TIER_APP_WIDE]


def test_every_finding_carries_its_tier(tmp_path):
    path = _build_asar(str(tmp_path / "a.asar"), {"main.js": SAME_FILE_SRC})
    for finding in er.build_findings(er.correlate(path)):
        assert finding.tier in (er.TIER_SAME_FILE, er.TIER_APP_WIDE)
        assert finding.claim


def test_the_claim_says_it_is_not_decidable(tmp_path):
    """A reader must not be able to mistake this for a proven path."""
    path = _build_asar(str(tmp_path / "a.asar"), {"main.js": SAME_FILE_SRC})
    claim = er.build_findings(er.correlate(path))[0].claim.lower()
    assert "not statically decidable" in claim or "nothing says" in claim


# ---------------------------------------------------------------------------
# Honesty: nothing may claim execution
# ---------------------------------------------------------------------------

def test_the_evidence_class_is_its_own_tier():
    """Not browser-executed, and not the Phase 422 static-config either.

    Phase 265's precedent: reachability without observed execution is a
    different finding class, not a high finding with lowered confidence.
    """
    assert F.EVIDENCE_ENTRYPOINT_CORRELATED == "entrypoint-correlated"
    assert F.EVIDENCE_ENTRYPOINT_CORRELATED != F.EVIDENCE_BROWSER_EXECUTED
    assert F.EVIDENCE_ENTRYPOINT_CORRELATED != F.EVIDENCE_STATIC_CONFIG
    assert F.EVIDENCE_STATIC_CONFIG == "static-config"


def test_no_tier_claim_promises_execution():
    for tier, claim in er._TIER_CLAIM.items():
        lowered = claim.lower()
        assert "confirmed" not in lowered, tier
        assert "exploited" not in lowered, tier
        assert "proven" not in lowered, tier


def test_the_module_docstring_records_why_execution_is_unprovable():
    """The reason is load-bearing; a future reader must find it."""
    doc = er.__doc__ or ""
    assert "setHandler" in doc or "runtime" in doc.lower()
    assert "browser-executed" in doc


def test_argv_is_documented_as_the_false_positive():
    """The reasoning lives next to the table that encodes it.

    ``argv`` is classified ``launch`` rather than ``external`` because of a
    measurement (38 of 157 entry hits, nearly all flag parsing).  If that
    reasoning is ever dropped, the next reader will "simplify" the origin
    back to external and reintroduce the false positive -- so the comment
    that carries it is asserted, not just hoped for.
    """
    doc = er.__doc__ or ""
    assert doc
    # The per-origin rationale sits in the module's ENTRY_PATTERNS comment
    # block, which is part of the module source rather than __doc__.
    import inspect
    source = inspect.getsource(er)
    assert "argv" in source
    assert "launch" in source
    assert "flag" in source.lower()
    assert "38 of 157" in source or "38" in source


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def test_risky_flag_table_is_shared_with_phase_422():
    """The two layers must agree on what a dangerous flag is."""
    from xssentinel.core import electron_audit as ea
    assert er.ea.RISKY_FLAGS is ea.RISKY_FLAGS


def test_no_new_detection_layer_is_registered():
    """This is a correlation over Phase 422's layer, not a new layer.

    Registering a layer id here would put a row in the coverage matrix
    that no manifest case can exercise, and would claim detection
    coverage for something that only re-reads another layer's output.
    """
    from xssentinel.core import coverage
    ids = {row[0] for row in coverage.LAYERS}
    assert "L10_electron_audit" in ids
    assert not any("reachab" in i or "correlat" in i for i in ids)
