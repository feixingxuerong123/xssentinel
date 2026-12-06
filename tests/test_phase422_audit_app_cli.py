# -*- coding: utf-8 -*-
"""Phase 422 (part B): the ``audit-app`` program mode.

The mode is sugar over ``--audit-app``, exactly like ``serve``/``selftest``/
``mcp`` are over their flags.  What these guards protect is therefore not
the sugar itself but the things a fifth mode can quietly break:

* **``scan`` must not change.**  The mode tables are global; a careless
  edit to ``_MODE_VISIBLE`` or ``_split_subcommand`` would change what the
  default mode parses or displays.  ``test_scan_still_parses_its_own_flags``
  and ``test_scan_help_is_still_complete`` pin that.
* **The exit-code contract.**  "audited and clean" and "could not audit"
  must never collapse into the same number -- that is how an unreadable
  path becomes a passing CI check.
* **The honesty of the output.**  Every finding says ``static-config``.
  A configuration audit that printed "confirmed XSS" would be an
  overclaim, and the wording is what a reader trusts.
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

from xssentinel import __main__ as m  # noqa: E402
from xssentinel import cli_audit_app as ca  # noqa: E402
from xssentinel.core import electron_audit as ea  # noqa: E402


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


@pytest.fixture()
def risky_app(tmp_path):
    return _build_asar(str(tmp_path / "risky.asar"), {
        "main.js": ("const w=new BrowserWindow({webPreferences:"
                    "{nodeIntegration:!0,contextIsolation:!1,sandbox:!1}})"),
    })


@pytest.fixture()
def clean_app(tmp_path):
    return _build_asar(str(tmp_path / "clean.asar"), {
        "main.js": ("const w=new BrowserWindow({webPreferences:"
                    "{nodeIntegration:!1,contextIsolation:!0,sandbox:!0}})"),
    })


class _Args:
    """The subset of argparse namespace ``run_audit_app`` reads."""

    def __init__(self, **kw):
        self.audit_app = None
        self.format = None
        self.output = None
        for k, v in kw.items():
            setattr(self, k, v)


# ---------------------------------------------------------------------------
# Mode registration
# ---------------------------------------------------------------------------

def test_audit_app_is_a_registered_mode():
    assert "audit-app" in m._SUBCOMMANDS
    assert m._SUBCOMMANDS["audit-app"] == ("--audit-app",)


def test_the_mode_set_is_pinned_in_one_place():
    """The exact mode set is asserted by tests/test_cli_subcommands.py.

    Repeating the literal set here would give two lists to keep in sync,
    and the second one to drift is always the one nobody runs.  This only
    checks that the registry this file exercises is the shared one.
    """
    from xssentinel.__main__ import _SUBCOMMANDS
    assert _SUBCOMMANDS is m._SUBCOMMANDS
    assert "audit-app" in _SUBCOMMANDS


def test_audit_app_has_a_visible_flag_set():
    assert "audit-app" in m._MODE_VISIBLE
    visible = m._MODE_VISIBLE["audit-app"]
    assert "audit_app" in visible
    assert "format" in visible and "output" in visible


def test_audit_app_has_help_metadata():
    assert "audit-app" in m._MODE_META
    description, epilog = m._MODE_META["audit-app"]
    assert description and epilog
    # The help must say what this mode is NOT, not just what it does.
    assert "static-config" in epilog
    assert "not prove" in epilog or "does not prove" in epilog


def test_audit_app_help_is_short():
    """A mode that dumped the full 650-line scan help would be a regression."""
    lines = len(m.build_parser("audit-app").format_help().splitlines())
    assert lines < 60, f"audit-app help is {lines} lines"


def test_scan_help_is_still_complete():
    lines = len(m.build_parser("scan").format_help().splitlines())
    assert lines > 500


def test_scan_still_parses_its_own_flags():
    """The default mode must be untouched by adding a fifth mode."""
    args = m.build_parser("scan").parse_args(
        ["-u", "http://127.0.0.1:1/", "--headless", "--crawl", "--async",
         "-f", "json"])
    assert args.headless and args.crawl and args.async_mode


def test_scan_does_not_require_audit_app():
    args = m.build_parser("scan").parse_args(["-u", "http://127.0.0.1:1/"])
    assert getattr(args, "audit_app", None) is None


# ---------------------------------------------------------------------------
# argv splitting
# ---------------------------------------------------------------------------

def test_mode_name_becomes_its_flag():
    mode, argv = m._split_subcommand(["audit-app", "app.asar"])
    assert mode == "audit-app"
    assert argv == ["--audit-app", "app.asar"]


def test_unknown_first_argument_is_still_left_alone():
    mode, argv = m._split_subcommand(["-u", "http://x/"])
    assert mode == "scan"
    assert argv == ["-u", "http://x/"]


def test_empty_argv_is_scan():
    assert m._split_subcommand([]) == ("scan", [])


def test_audit_app_help_is_not_swallowed_as_the_path():
    """``audit-app --help`` must print help, not parse "--help" as a path.

    The other modes use ``store_true`` so this cannot happen to them; a
    value-taking flag needs the special case, and this is the guard that
    would have caught its absence (the first run of this mode died with
    "expected one argument" instead of printing help).
    """
    mode, argv = m._split_subcommand(["audit-app", "--help"])
    assert mode == "audit-app"
    assert argv == ["--help"]

    mode2, argv2 = m._split_subcommand(["audit-app", "-h"])
    assert mode2 == "audit-app"
    assert argv2 == ["-h"]


def test_a_real_path_after_the_mode_is_still_passed_through():
    mode, argv = m._split_subcommand(["audit-app", "--help-me-not"])
    assert mode == "audit-app"
    assert argv == ["--audit-app", "--help-me-not"]


def test_value_taking_modes_table_holds_only_audit_app():
    """The special case must not start swallowing help for other modes."""
    assert m._VALUE_TAKING_MODES == {"audit-app"}


# ---------------------------------------------------------------------------
# Exit-code contract
# ---------------------------------------------------------------------------

def test_clean_app_exits_zero(clean_app, capsys):
    rc = ca.run_audit_app(_Args(audit_app=clean_app))
    assert rc == ca.EXIT_CLEAN == 0


def test_risky_app_exits_one(risky_app, capsys):
    rc = ca.run_audit_app(_Args(audit_app=risky_app))
    assert rc == ca.EXIT_FINDINGS == 1


def test_unreadable_target_exits_two(tmp_path, capsys):
    rc = ca.run_audit_app(_Args(audit_app=str(tmp_path / "nope.asar")))
    assert rc == ca.EXIT_UNREADABLE == 2


def test_missing_path_argument_exits_two(capsys):
    rc = ca.run_audit_app(_Args(audit_app=None))
    assert rc == ca.EXIT_UNREADABLE


def test_corrupt_archive_exits_two_not_clean(tmp_path, capsys):
    """An unreadable archive must never read as "audited and clean".

    Collapsing these two is how a broken path becomes a passing CI gate.
    """
    bad = tmp_path / "bad.asar"
    bad.write_bytes(b"definitely not an asar archive")
    rc = ca.run_audit_app(_Args(audit_app=str(bad)))
    assert rc == ca.EXIT_UNREADABLE


def test_the_three_exit_codes_are_distinct():
    codes = {ca.EXIT_CLEAN, ca.EXIT_FINDINGS, ca.EXIT_UNREADABLE}
    assert len(codes) == 3


# ---------------------------------------------------------------------------
# Report shape
# ---------------------------------------------------------------------------

def test_findings_are_grouped_per_file(risky_app):
    audit = ea.audit_package(risky_app)
    rows = ca.build_findings(audit)
    assert len(rows) == 1, "one row per file, not one per flag"
    assert rows[0]["file"] == "main.js"
    assert rows[0]["flags"] == {"nodeIntegration": True,
                                "contextIsolation": False,
                                "sandbox": False}


def test_every_finding_declares_static_config(risky_app):
    rows = ca.build_findings(ea.audit_package(risky_app))
    assert rows
    for row in rows:
        assert row["evidence_class"] == "static-config"


def test_finding_locations_carry_the_flag_name(risky_app):
    """The human output groups by line and names the flags found there."""
    rows = ca.build_findings(ea.audit_package(risky_app))
    for loc in rows[0]["locations"]:
        assert loc["key"] in ea.RISKY_FLAGS
        assert loc["line"] >= 1


def test_findings_are_sorted_worst_first(tmp_path):
    path = _build_asar(str(tmp_path / "mixed.asar"), {
        "a-low.js": "webPreferences:{sandbox:!1}",
        "b-high.js": "webPreferences:{nodeIntegration:!0}",
    })
    rows = ca.build_findings(ea.audit_package(path))
    assert [r["severity"] for r in rows] == ["high", "low"]


def test_json_payload_shape(risky_app, tmp_path):
    out = str(tmp_path / "r.json")
    rc = ca.run_audit_app(_Args(audit_app=risky_app, format="json",
                                output=out))
    assert rc == ca.EXIT_FINDINGS
    data = json.loads(io.open(out, encoding="utf-8").read())
    assert data["mode"] == "audit-app"
    assert data["evidence_class"] == "static-config"
    assert data["finding_count"] == len(data["findings"]) == 1
    assert data["files_scanned"] >= 1


def test_json_records_truncated_files(tmp_path, monkeypatch):
    """A capped read must be visible in the machine-readable form too."""
    monkeypatch.setattr(ea, "_MAX_SOURCE_BYTES", 10)
    path = _build_asar(str(tmp_path / "big.asar"),
                       {"big.js": "x" * 60 + "nodeIntegration:!0"})
    out = str(tmp_path / "r.json")
    ca.run_audit_app(_Args(audit_app=path, format="json", output=out))
    data = json.loads(io.open(out, encoding="utf-8").read())
    assert data["files_truncated"] == 1


def test_unwritable_output_path_is_not_reported_as_clean(clean_app, capsys):
    """A failed write must not return the "nothing found" code."""
    rc = ca.run_audit_app(_Args(audit_app=clean_app, format="json",
                                output="Z:/definitely/not/here/r.json"))
    assert rc == ca.EXIT_UNREADABLE


# ---------------------------------------------------------------------------
# Output wording
# ---------------------------------------------------------------------------

def test_human_output_states_the_evidence_class(risky_app):
    text = ca.format_human("x", ea.audit_package(risky_app),
                           ca.build_findings(ea.audit_package(risky_app)))
    assert "static-config" in text


def test_human_output_never_claims_a_proven_xss(risky_app):
    audit = ea.audit_package(risky_app)
    text = ca.format_human("x", audit, ca.build_findings(audit))
    lowered = text.lower()
    assert "confirmed xss" not in lowered
    assert "exploited" not in lowered


def test_truncation_is_announced_not_hidden(tmp_path, monkeypatch):
    monkeypatch.setattr(ea, "_MAX_SOURCE_BYTES", 10)
    path = _build_asar(str(tmp_path / "big.asar"),
                       {"big.js": "x" * 60 + "nodeIntegration:!0"})
    audit = ea.audit_package(path)
    text = ca.format_human("x", audit, ca.build_findings(audit))
    assert "cap" in text.lower() or "truncat" in text.lower()


def test_one_snippet_per_line_not_per_flag():
    """Three flags on one minified line must print once, not three times."""
    locations = [
        {"file": "m.js", "line": 7, "key": "nodeIntegration", "snippet": "s"},
        {"file": "m.js", "line": 7, "key": "contextIsolation", "snippet": "s"},
        {"file": "m.js", "line": 7, "key": "sandbox", "snippet": "s"},
    ]
    grouped = ca._by_line(locations)
    assert list(grouped) == [7]
    assert len(grouped[7]) == 3


def test_by_line_keeps_distinct_lines_apart():
    locations = [
        {"file": "m.js", "line": 7, "key": "sandbox", "snippet": "s"},
        {"file": "m.js", "line": 9, "key": "sandbox", "snippet": "s"},
    ]
    grouped = ca._by_line(locations)
    assert sorted(grouped) == [7, 9]
