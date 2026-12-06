# -*- coding: utf-8 -*-
"""Phase 347: the "don't pile it back into the main file" rule, measured.

Why budgets instead of exact counts
-----------------------------------
AGENTS.md stated the Mixin split as a dated measurement (2026-10-05: core
1869 / layers 769 / crawl 406 / stored 579 / findings 216) and derived a rule
from it: new capability goes into the matching Mixin.  Four weeks later the
real numbers were 2246 / 936 / 483 / 982 / 377 -- the core grew 20% and
``scanner_stored`` grew 70% -- and nothing failed, because a number in prose
is not an instrument.  Pinning the *exact* count would be worse: every
one-line edit would break the build, the gate would be disabled within a
week, and a disabled gate is indistinguishable from no gate.

So the pinned quantity is the **ceiling**.  Exceeding it is not forbidden, it
is *deliberate*: split the file, or raise the budget in the same commit and
say why.  Both are reviewable; drift is not.

Why both directions are checked
-------------------------------
A budget table can fail in two ways, and only one of them looks like a
failure.  A file over budget is loud.  A *new* Mixin that nobody budgeted is
silent -- it is simply not in the table, so nothing measures it, which is the
same "the set itself can grow without an alarm" shape this project has been
caught by before.  ``test_every_mixin_has_a_budget`` closes that direction.
"""
import os
import re

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_CORE = os.path.join(_ROOT, "xssentinel", "core")

#: file name -> ceiling in physical lines (``wc -l``).
#: 2026-11-01 measured values are in AGENTS.md; the ceiling is that value plus
#: ~10%, which is roughly one feature's worth of headroom before a decision.
BUDGETS = {
    # Phase 356 (2026-11-03) raise: marker-form fan-out is interleaved inside
    # _try_payload and _detect_quote_escaping sits next to its sibling probe
    # _probe_reflection_profile -- the reflection path already lives in this
    # file, so the ceiling follows the table convention (measured + ~10%)
    # instead of splitting half a method into another file.  Measured at
    # raise time: 2438 / 1107.  Lowered again when the payload-variant ladder
    # left _try_payload: 2272 measured.  Lowered again when the four probe
    # phases left it for scanner_payload_try.py: 2123 measured, ceiling +~10%.
    "scanner.py": 2350,
    "scanner_layers.py": 1050,
    "scanner_crawl.py": 550,
    # Phase 371: three Phase-364 shape probes moved out of scanner.py
    # (193 lines measured at split time) so the core stays under its ceiling.
    "scanner_shapes.py": 215,
    "scanner_stored.py": 1200,
    # Phase 352: stored auto-discovery is its own Mixin (125 lines measured)
    # so the stored round-trip file stays under its ceiling.
    "scanner_stored_auto.py": 150,
    # 2026-12: the five stages of the old 436-line _scan_param (queue build,
    # structured pre-encode, CSP gates, payload loop, bounded fallbacks) moved
    # here, driven by one ParamScanState, so scanner.py keeps only the wiring
    # its parity tests pin.  Measured at split time: 377.
    "scanner_param_scan.py": 415,
    # 2026-12: the four payload-variant sources _try_payload used to decide
    # between (static transforms, context mutations, multi-encoding chains, WAF
    # bypass chains) plus the Phase 31 ordering moved here as a pure function,
    # so the probe loop in scanner.py is a loop again.  Measured: 143.
    "scanner_payload_variants.py": 160,
    # 2026-12: the four phases _try_payload ran inline -- the marker-form plain
    # probes with their two response-driven retries, the transform ladder, the
    # concat-stamp retry and the time-based OOB fallback -- moved here as
    # stages over one PayloadTryState, each keeping its own entry condition and
    # its own "a finding was recorded" return.  Measured: 245.
    "scanner_payload_try.py": 275,
    # Phase 423: 450 -> 505.  Two evidence-class constants plus the
    # reasoning that keeps them honest -- EVIDENCE_ENTRYPOINT_CORRELATED
    # and EVIDENCE_STATIC_CONFIG.  This is contract, not growth: the
    # evidence vocabulary is the thing that stops the Electron layers
    # from claiming execution they cannot prove, so it belongs beside the
    # four browser-* tiers rather than in a second module.  Measured 457,
    # ceiling is measured + ~10% per the table convention.
    "findings.py": 505,
    "async_scanner.py": 1600,
    "async_scanner_layers.py": 2350,
    "async_scanner_crawl.py": 650,
    "async_scanner_common.py": 520,
    "async_scanner_verify.py": 145,
}

#: Every file the two pipelines are split into.  Listed explicitly (not
#: globbed) so a new Mixin shows up as a test failure, not as a file the
#: budget table silently never covered.
_MIXIN_FAMILY = set(BUDGETS)

#: Phase 413: the report package, one module per output format.  Same contract
#: as BUDGETS, same reason: eight formats in one 1630-line file meant every
#: format change touched a file nobody measured (Phase 411 edited six of the
#: eight in a single commit).  Measured at split time, ceiling is measured
#: plus ~10%.
_REPORT_DIR = os.path.join(_CORE, "report")
REPORT_BUDGETS = {
    "__init__.py": 80,
    "junit.py": 95,
    "structured.py": 120,
    "poc.py": 120,
    "common.py": 175,
    "markdown.py": 195,
    "burp.py": 200,
    "sarif.py": 225,
    "nuclei.py": 290,
    "html.py": 435,
}


def _line_count(path: str) -> int:
    with open(path, "rb") as fh:
        return fh.read().count(b"\n")


def test_every_mixin_has_a_budget():
    """Both directions: no unbudgeted Mixin, no budget for a missing file."""
    on_disk = {name for name in os.listdir(_CORE)
               if re.match(r"^(async_)?scanner(_[a-z_]+)?\.py$", name)
               or name == "findings.py"}
    missing_budget = on_disk - _MIXIN_FAMILY
    assert not missing_budget, (
        "these Mixin files have no line budget, so nothing measures them: "
        f"{sorted(missing_budget)} -- add them to BUDGETS")
    vanished = _MIXIN_FAMILY - on_disk
    assert not vanished, (
        f"BUDGETS names files that no longer exist: {sorted(vanished)} -- "
        "a stale budget is a measurement of nothing")


def test_no_mixin_exceeds_its_budget():
    over = []
    for name, budget in sorted(BUDGETS.items()):
        actual = _line_count(os.path.join(_CORE, name))
        if actual > budget:
            over.append(f"{name}: {actual} > {budget} (+{actual - budget})")
    assert not over, (
        "Mixin over budget -- split it, or raise the ceiling in this commit "
        "and say why in the message:\n  " + "\n  ".join(over))


def test_budget_has_headroom_but_is_not_decorative():
    """A ceiling set 3x above reality measures nothing.

    The other failure mode of a ratchet: budgets raised "to be safe" until
    they can never fire.  Headroom is capped at 25% so the table keeps
    describing the architecture instead of blessing any future size.
    """
    loose = []
    for name, budget in sorted(BUDGETS.items()):
        actual = _line_count(os.path.join(_CORE, name))
        if actual and budget > actual * 1.25:
            loose.append(f"{name}: budget {budget} vs actual {actual}")
    assert not loose, (
        "budget headroom above 25% makes the ceiling unfalsifiable:\n  "
        + "\n  ".join(loose))


def test_doc_points_at_this_gate():
    """A rule whose gate is not discoverable from the rule does not get run."""
    with open(os.path.join(_ROOT, "AGENTS.md"), encoding="utf-8") as fh:
        doc = fh.read()
    assert "tests/test_architecture_scale.py" in doc, (
        "AGENTS.md must name the gate that enforces its own architecture rule")


# ---------------------------------------------------------------------------
# The prose is a restatement of BUDGETS, so it must be derived from it.
# ---------------------------------------------------------------------------

#: (file, label) in the order the two docs write them.  Kept next to BUDGETS
#: because the pair is the contract: a label here without a budget there is a
#: phrase nobody can build, and a budget with no label is a number the docs
#: never quote.
_SYNC_RULE = (("scanner.py", "核心"), ("scanner_layers.py", "layers"),
              ("scanner_crawl.py", "crawl"), ("scanner_stored.py", "stored"),
              ("findings.py", "findings"))
_SYNC_TABLE = _SYNC_RULE[:4]
_ASYNC_ORDER = (("async_scanner.py", "核心"),
                ("async_scanner_layers.py", "layers"),
                ("async_scanner_crawl.py", "crawl"),
                ("async_scanner_verify.py", "verify"),
                ("async_scanner_common.py", "common"))


def _phrase(pairs) -> str:
    return " / ".join(f"{label} {BUDGETS[name]}" for name, label in pairs)


def _doc(rel: str) -> str:
    with open(os.path.join(_ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def test_docs_quote_the_budget_table():
    """Raise a ceiling in BUDGETS and both restatements go red together.

    Phase 412: the table was raised to 2650 / 1200 in Phase 356 and the two
    places that *state the rule* (AGENTS.md's rule sentence, ARCHITECTURE.md's
    composition table) kept saying 2400 / 1100 for eight weeks.  Nothing
    failed, because `test_doc_points_at_this_gate` only checked that the file
    name appeared -- a guard that measured the mention, not the number.  The
    expected strings are now built from BUDGETS, so the failure message names
    the exact phrase to paste.
    """
    expected = {
        "AGENTS.md": [_phrase(_SYNC_RULE),
                      " / ".join(str(BUDGETS[n]) for n, _ in _ASYNC_ORDER)],
        os.path.join("docs", "ARCHITECTURE.md"): [_phrase(_SYNC_TABLE),
                                                  _phrase(_ASYNC_ORDER)],
    }
    for rel, phrases in expected.items():
        text = _doc(rel)
        for phrase in phrases:
            assert phrase in text, (
                f"{rel} does not restate BUDGETS: expected {phrase!r}. "
                "The budget table is the authority -- update the prose in the "
                "same commit that raises a ceiling, or the rule it states is "
                "no longer the rule that is enforced.")


# ---------------------------------------------------------------------------
# The report package is budgeted the same way the scanner mixins are.
# ---------------------------------------------------------------------------

def test_every_report_module_has_a_budget():
    """Both directions, for the same reason as the Mixin table."""
    on_disk = {name for name in os.listdir(_REPORT_DIR)
               if name.endswith(".py")}
    missing = on_disk - set(REPORT_BUDGETS)
    assert not missing, (
        "these report modules have no line budget, so nothing measures them: "
        f"{sorted(missing)} -- add them to REPORT_BUDGETS")
    vanished = set(REPORT_BUDGETS) - on_disk
    assert not vanished, (
        f"REPORT_BUDGETS names modules that no longer exist: {sorted(vanished)}")


def test_no_report_module_exceeds_its_budget():
    over = []
    for name, budget in sorted(REPORT_BUDGETS.items()):
        actual = _line_count(os.path.join(_REPORT_DIR, name))
        if actual > budget:
            over.append(f"{name}: {actual} > {budget} (+{actual - budget})")
    assert not over, (
        "report module over budget -- split it, or raise the ceiling in this "
        "commit and say why in the message:/n  " + "\n  ".join(over))


def test_report_budget_has_headroom_but_is_not_decorative():
    loose = []
    for name, budget in sorted(REPORT_BUDGETS.items()):
        actual = _line_count(os.path.join(_REPORT_DIR, name))
        if actual and budget > actual * 1.25:
            loose.append(f"{name}: budget {budget} vs actual {actual}")
    assert not loose, (
        "report budget headroom above 25% makes the ceiling unfalsifiable:/n  "
        + "\n  ".join(loose))


def test_architecture_report_table_quotes_report_budgets():
    """The report table in ARCHITECTURE.md is a restatement, like the Mixin one.

    Phase 412 fixed exactly this drift for BUDGETS; adding a second table
    without the same guard would recreate the surface it just closed.
    """
    text = _doc(os.path.join("docs", "ARCHITECTURE.md"))
    match = re.search(r"^### 报告层.*?$(.*?)^### ", text, re.M | re.S)
    assert match, "ARCHITECTURE.md no longer has the 报告层 section"
    section = match.group(1)
    rows = dict(re.findall(r"^\| `([a-z_]+\.py)` \|[^|]*\| (\d+) \|$",
                           section, re.M))
    quoted = {name: int(n) for name, n in rows.items()}
    assert quoted == REPORT_BUDGETS, (
        "ARCHITECTURE.md's report table disagrees with REPORT_BUDGETS: "
        f"doc={quoted}, code={REPORT_BUDGETS}")


# ---------------------------------------------------------------------------
# Everything else above the threshold.  No Mixin split, no format split: these
# are the modules that were simply never measured, and the point is to measure
# them before deciding whether to split any of them.
# ---------------------------------------------------------------------------

#: Phase 416: a module over ``LARGE_MODULE_THRESHOLD`` lines must have a
#: ceiling somewhere -- here, in BUDGETS, or in REPORT_BUDGETS.  The ceiling is
#: the measured size plus ~10%; none of these files is being split this round,
#: so the number is a ratchet, not a target.
LARGE_MODULE_BUDGETS = {
    # Phase T5 (2026-12-05): two modern-only tool handlers + their state
    # wiring. Measured 2749 at raise time; 2880 keeps ~5% headroom and leaves
    # the module un-split (the schemas already live in mcp_schemas.py).
    "api/mcp_server.py": 2880,
    # Phase T5 (2026-12-05): two modern-only agent tools add their input and
    # output schemas here on purpose -- one schema owner for MCP and the
    # derived ToolSpec catalogue. Measured 988 at raise time; 1040 keeps the
    # same ~5% headroom used for the other actively edited module above.
    "api/mcp_schemas.py": 1040,
    "core/dom_engine.py": 1520,
    "core/dom_assets.py": 1035,
    "__main__.py": 2495,
    "core/verifier.py": 1960,
    # Stage A (2026-12-05): capabilities + SSE added one route, one stream
    # response path, and the Flask adapter branch. Measured 1751 at raise
    # time; kept at +5.7% rather than the table's usual +10% because Stage A
    # still has engagement/approval routes to land.
    "api/server.py": 1850,
    "cli_runner.py": 1760,
    "core/sandbox.py": 1600,
    "core/report_ai.py": 1310,
    "core/sandbox_parser.py": 1280,
    "core/csp.py": 1145,
    "core/passive_proxy.py": 1135,
}

#: Why 1000: below this a module is still readable in one sitting, and a table
#: that lists 40 files gets skimmed.  Above it, "nobody measured this" is how
#: scanner.py reached 2638 without a single failure.
LARGE_MODULE_THRESHOLD = 1000

_PKG_ROOT = os.path.join(_ROOT, "xssentinel")


def _pkg_rel(dirpath: str, filename: str) -> str:
    return os.path.relpath(os.path.join(dirpath, filename),
                           _PKG_ROOT).replace(os.sep, "/")


def _all_budgets() -> dict[str, int]:
    """rel-path -> ceiling, from all three tables, refusing duplicates.

    Three tables exist because they were introduced for three different
    reasons (Mixin split, format split, never measured); a file in two of them
    would have two ceilings and the lower one would silently win.
    """
    out = {f"core/{name}": ceiling for name, ceiling in BUDGETS.items()}
    for name, ceiling in REPORT_BUDGETS.items():
        rel = f"core/report/{name}"
        assert rel not in out, f"budgeted twice: {rel}"
        out[rel] = ceiling
    for rel, ceiling in LARGE_MODULE_BUDGETS.items():
        assert rel not in out, f"budgeted twice: {rel}"
        out[rel] = ceiling
    return out


def test_every_large_module_is_budgeted():
    """Derived from the tree: a module that grows past the threshold is caught.

    This is the direction that was missing entirely -- a file that nobody put
    in a table was invisible, which is the state scanner.py was in before
    Phase 347.
    """
    budgets = _all_budgets()
    unbudgeted = []
    for dirpath, _dirnames, filenames in os.walk(_PKG_ROOT):
        for filename in filenames:
            if not filename.endswith(".py"):
                continue
            rel = _pkg_rel(dirpath, filename)
            if rel in budgets:
                continue
            n = _line_count(os.path.join(dirpath, filename))
            if n > LARGE_MODULE_THRESHOLD:
                unbudgeted.append(f"{rel}: {n} > {LARGE_MODULE_THRESHOLD}")
    assert not unbudgeted, (
        "these modules are large and measured by nothing -- add them to "
        "LARGE_MODULE_BUDGETS (measured + ~10%) in the same commit:/n  "
        + "\n  ".join(sorted(unbudgeted)))


def test_no_module_exceeds_its_budget():
    over = []
    for rel, ceiling in sorted(_all_budgets().items()):
        actual = _line_count(os.path.join(_PKG_ROOT, rel))
        if actual > ceiling:
            over.append(f"{rel}: {actual} > {ceiling} (+{actual - ceiling})")
    assert not over, (
        "module over budget -- split it, or raise the ceiling in this commit "
        "and say why in the message:/n  " + "\n  ".join(over))


def test_large_module_budgets_have_headroom_but_are_not_decorative():
    loose = []
    for rel, ceiling in sorted(_all_budgets().items()):
        actual = _line_count(os.path.join(_PKG_ROOT, rel))
        if actual and ceiling > actual * 1.25:
            loose.append(f"{rel}: budget {ceiling} vs actual {actual}")
    assert not loose, (
        "headroom above 25% makes the ceiling unfalsifiable:/n  "
        + "\n  ".join(loose))
