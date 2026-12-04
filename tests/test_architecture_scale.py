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
    # raise time: 2438 / 1107.
    "scanner.py": 2650,
    "scanner_layers.py": 1050,
    "scanner_crawl.py": 550,
    # Phase 371: three Phase-364 shape probes moved out of scanner.py
    # (193 lines measured at split time) so the core stays under its ceiling.
    "scanner_shapes.py": 215,
    "scanner_stored.py": 1200,
    # Phase 352: stored auto-discovery is its own Mixin (125 lines measured)
    # so the stored round-trip file stays under its ceiling.
    "scanner_stored_auto.py": 150,
    "findings.py": 450,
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
