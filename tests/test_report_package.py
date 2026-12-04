# -*- coding: utf-8 -*-
"""Phase 413: ``core/report`` is a package, and the split must not change it.

Why this file exists
--------------------
The split was mechanical -- every top-level block was copied by AST line range,
so the *text* is identical.  That is exactly what makes the one silent failure
mode so easy to miss: an in-function lazy import.  ``from . import compliance``
was relative to ``core`` when report was a module; inside
``core/report/html.py`` the same line means "the report package".  The
``ImportError`` is swallowed by the surrounding ``except Exception`` + debug
log, so the HTML report simply loses its Compliance Mapping section -- no
exception, no failing test, 3.7 KB smaller output.

The differential run (old module vs new package, nine formats, byte-for-byte)
is what caught it.  These tests keep it caught: the import level is a static
fact, so it does not need a browser or a fixture to check.
"""
import ast
import os
import re

from xssentinel.core import report

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_PKG = os.path.join(_ROOT, "xssentinel", "core", "report")

#: One-dot imports inside the package mean "sibling in core/report".  Anything
#: that meant "a module in core" before the split must be two dots now; the
#: regex cannot tell intent apart, and neither can the runtime -- which is why
#: the fix is to forbid the shape rather than to trust review.
_ONE_DOT_IMPORT = re.compile(r"^\s*from\s+\.\s+import\s+", re.M)

_PUBLIC = (
    "build_html", "scan_status", "build_json", "build_csv", "build_sarif",
    "build_junit", "build_markdown", "build_burp_xml", "build_nuclei_yaml",
    "write_poc_dir", "write_nuclei_dir",
)

#: Private helpers that existing tests and tools import by name.  They are
#: re-exported so the split is invisible to its callers.
_PRIVATE = (
    "_esc", "_safe_url", "_sink_suffix", "_interop_type_name",
    "_matcher_skeleton", "_nuclei_slug", "_nuclei_template", "_md_cell",
)


def _sources():
    for name in sorted(os.listdir(_PKG)):
        if name.endswith(".py"):
            path = os.path.join(_PKG, name)
            with open(path, encoding="utf-8") as fh:
                yield name, fh.read()


def test_no_one_dot_imports_inside_the_package():
    offenders = [f"{name}:{text[:m.start()].count(chr(10)) + 1}"
                 for name, text in _sources()
                 for m in [_ONE_DOT_IMPORT.search(text)] if m]
    assert not offenders, (
        "one-dot `from . import X` inside core/report means 'a sibling report "
        "module', not 'a module in core' -- it will ImportError and, where the "
        "caller wraps it in `except Exception`, degrade silently.  Use "
        f"`from .. import X`: {offenders}")


def test_public_surface_is_reexported():
    missing = [n for n in _PUBLIC if not callable(getattr(report, n, None))]
    assert not missing, f"report no longer exports: {missing}"
    assert set(_PUBLIC) <= set(report.__all__), (
        "every public builder must be in __all__, or `import *` silently "
        "drops it")


def test_private_helpers_are_reexported():
    missing = [n for n in _PRIVATE if not hasattr(report, n)]
    assert not missing, (
        f"tests/tools import these by name from core.report: {missing}")


def test_every_public_name_in_a_module_is_exported():
    """A new builder added to a module but not to __init__ is invisible.

    Same shape as the Mixin registry lesson: the set of exported names must
    not be able to grow (or shrink) without the package surface noticing.
    """
    declared = set()
    for _name, text in _sources():
        for node in ast.parse(text).body:
            if isinstance(node, (ast.FunctionDef, ast.Assign)):
                nm = getattr(node, "name", None) or (
                    node.targets[0].id
                    if hasattr(node.targets[0], "id") else None)
                if nm and not nm.startswith("_"):
                    declared.add(nm)
    assert declared == set(report.__all__), (
        "public names defined in report modules and names exported by the "
        f"package disagree: modules={sorted(declared)}, "
        f"__all__={sorted(report.__all__)}")


def test_every_subpackage_is_declared_for_wheels():
    """Editable installs hide this; wheels do not.

    ``[tool.setuptools] packages`` is an explicit list.  A subpackage that is
    not in it imports fine from a checkout (editable install) and is simply
    absent from the wheel -- the failure surfaces only for someone who pip
    installs the release.  Derived from the tree, not from a name list, so the
    next subpackage cannot repeat it.
    """
    declared_text = open(os.path.join(_ROOT, "pyproject.toml"),
                         encoding="utf-8").read()
    block = re.search(r"^packages = \[(.*?)\]", declared_text, re.M | re.S)
    assert block, "pyproject.toml no longer has a [tool.setuptools] packages list"
    declared = set(re.findall(r'"([^"]+)"', block.group(1)))

    pkg_root = os.path.join(_ROOT, "xssentinel")
    on_disk = set()
    for dirpath, _dirnames, filenames in os.walk(pkg_root):
        if "__init__.py" in filenames:
            on_disk.add(os.path.relpath(dirpath, _ROOT).replace(os.sep, "."))

    assert on_disk - declared == set(), (
        "subpackages missing from pyproject's packages list (present in an "
        f"editable install, absent from a wheel): {sorted(on_disk - declared)}")
    assert declared - on_disk == set(), (
        f"pyproject declares packages that are not on disk: {sorted(declared - on_disk)}")


def test_no_module_shadows_a_package():
    """``core/report.py`` next to ``core/report/`` is two importable objects.

    Python prefers the package, so the stale module is dead code that still
    ships: the first wheel built after the split contained both, because
    ``build/lib`` held a month-old ``report.py``.  Source-level is the cheap
    half of that check (the build directory is gitignored and rebuilt).
    """
    offenders = []
    pkg_root = os.path.join(_ROOT, "xssentinel")
    for dirpath, dirnames, _filenames in os.walk(pkg_root):
        for name in dirnames:
            if os.path.isfile(os.path.join(dirpath, name + ".py")):
                offenders.append(os.path.relpath(
                    os.path.join(dirpath, name + ".py"), _ROOT))
    assert not offenders, (
        f"a module and a package share a name; the module is unreachable: {offenders}")
