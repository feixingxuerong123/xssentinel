"""Single source of truth for what this build can do (Stage A1).

Why this module exists
----------------------
``api/server._version_info`` used to carry a hand-written list of 26 layer
names while ``core/coverage.LAYERS`` had 56. The desktop console reads that
list and printed "26 个检测层" next to a scanner that actually ran 56. A
capability list that can disagree with the code it describes is worse than no
list: it teaches every client -- human or agent -- a false model of the tool.

The fix is structural, not a one-off edit: the list is *derived* from the
layer registry. Adding a layer to ``coverage.LAYERS`` updates the API, the
console, and any agent that asks for capabilities, without a second place to
remember. The optional-feature flags are the only hand-written part, and each
one is a ``find_spec`` probe, not a promise.

What this module deliberately does NOT do
-----------------------------------------
* It does not import optional dependencies (Playwright, Flask, aiohttp).
  ``find_spec`` answers "installed?" without paying the import cost or
  failing on a broken install.
* It does not decide whether a layer is *enabled* for a particular scan.
  That is the scanner's budget/policy decision; this is the build's surface.
"""
from __future__ import annotations

import importlib.util

from .coverage import LAYERS

__all__ = ["capabilities", "detection_layers", "feature_flags", "layer_ids"]


def _installed(module: str) -> bool:
    """True when ``module`` can be imported without importing it.

    ``find_spec`` raises ``ModuleNotFoundError`` for a missing top-level
    package and ``ValueError`` for a malformed name; both mean "not
    available" here. A package whose own import is broken still returns a
    spec, which is the honest answer: it is installed, and the failure will
    surface at use time with a real traceback.
    """
    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):
        return False


def detection_layers() -> list[dict]:
    """Return the registered layers as JSON-ready records, in registry order."""
    return [
        {"id": layer_id, "name": name, "phase": phase}
        for layer_id, name, phase in LAYERS
    ]


def layer_ids() -> list[str]:
    """Return just the ids -- the shape older ``/api/v1/info`` clients expect."""
    return [layer_id for layer_id, _name, _phase in LAYERS]


def feature_flags() -> dict[str, bool]:
    """Optional capabilities of *this* installation.

    These are installation facts, not product promises: ``headless`` is False
    on a box without Playwright, and a client that needs browser-confirmed
    evidence must check it rather than assume ``--headless`` did something.
    """
    return {
        "headless": _installed("playwright"),
        "async": _installed("aiohttp"),
        "flask_api": _installed("flask"),
        "js_ast": _installed("esprima"),
        "nuclei_templates": _installed("yaml"),
        # Always-on surfaces of the stdlib build.
        "mcp": True,
        "sse": True,
        "persistence": True,
        "passive_proxy": True,
    }


def capabilities() -> dict:
    """The full capability document served by ``/api/v1/info`` and ``/capabilities``."""
    return {
        "detection_layers": layer_ids(),
        "detection_layer_details": detection_layers(),
        "layer_count": len(LAYERS),
        "features": feature_flags(),
    }
