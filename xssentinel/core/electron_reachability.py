# -*- coding: utf-8 -*-
"""Phase 423: entry-point / dangerous-renderer correlation for Electron clients.

Phase 422 answered "can this renderer reach Node?".  That is necessary and
not sufficient: a renderer nobody can reach is a hardening gap, not an
escalation path.  This module answers the second half -- "**is there an
entry point that feeds it?**" -- and stops there, deliberately.

What an entry point is
----------------------
A place where bytes an attacker can influence enter the application's main
process:

    setAsDefaultProtocolClient   registers a `myapp://` scheme; any page
                                 can navigate to it
    app.on("open-url")           receives that scheme's URL (macOS/Linux)
    app.on("second-instance")    receives argv from a second launch
    process.argv                 read directly at startup
    ipcMain.on / ipcMain.handle  messages from a renderer -- attacker
                                 controlled only if that renderer is
                                 already compromised, so counted separately

Why this cannot claim execution
-------------------------------
Measured on a real application (2026-12-07): the ``open-url`` handler is

    app.on("open-url", (e, t) => { ... activeHandler$1(t) ... })
    __workbuddyEarlyOpenUrl = { setHandler(e) { activeHandler$1 = e } }

``activeHandler$1`` is assigned at runtime by ``setHandler``.  No static
reader can follow ``t`` from the event to the window that eventually loads
it -- the sink is behind a runtime-injected function reference.  A layer
that reported "confirmed" here would be guessing and calling it a verdict.

So the evidence class is ``entrypoint-correlated``, not
``browser-executed``.  That mirrors Phase 265's ``dom_sink_reachability``:
reachability without observed execution is its own finding class, not a
high finding with the confidence turned down.

Correlation strength
--------------------
Two tiers, because "same file" and "same application" are different
claims:

* **same-file** -- the entry point and the dangerous ``webPreferences``
  appear in one source file.  This is the strongest static signal: the
  code that opens a window and the code that handles the deep link are
  usually the same module.  Still not proof -- a file can hold both
  without one feeding the other.
* **app-wide** -- both exist somewhere in the package.  Architecturally
  the path exists; nothing says these two pieces talk to each other.

The tier is stated on every finding so a reader knows which claim is being
made.  ``severity`` follows the tier, and neither tier may claim
execution.

Nothing is executed and no request is made; this reads files only.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import electron_audit as ea

# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------

#: ``(id, pattern, who controls the bytes)``.
#:
#: Three origins, not two, because "a page can navigate to it" and "the
#: bytes came from whoever launched the process" are different claims.
#:
#: * ``external`` -- any web page can supply these bytes with no prior
#:   compromise of this app: a registered scheme, the ``open-url`` event
#:   that carries it, or a second launch's argv handed over by the OS.
#: * ``launch`` -- ``process.argv`` read directly.  Measured on a real
#:   application this is by far the most common match (38 of 157 entry
#:   hits) and almost all of it is flag parsing such as
#:   ``--silent-launch`` -- bytes the attacker does not get to choose.
#:   Kept as its own origin so it can never be counted as an externally
#:   reachable URL on the strength of being in the same file.
#: * ``renderer`` -- ``ipcMain`` messages.  Attacker-controlled only once
#:   a renderer already runs attacker code, which is a different starting
#:   point, so it never forms a path on its own.
ENTRY_PATTERNS: list[tuple[str, str, str]] = [
    ("protocol_client", r"setAsDefaultProtocolClient\s*\(", "external"),
    ("open_url", r"\.on\s*\(\s*[\"'`]open-url[\"'`]", "external"),
    ("second_instance", r"\.on\s*\(\s*[\"'`]second-instance[\"'`]",
     "external"),
    ("argv", r"process\.argv", "launch"),
    ("ipc_main", r"ipcMain\s*\.\s*(?:on|handle)\s*\(", "renderer"),
]

_COMPILED = [(eid, re.compile(pat), origin)
             for eid, pat, origin in ENTRY_PATTERNS]


@dataclass(frozen=True)
class EntryHit:
    """One entry point found in one source file."""

    id: str
    origin: str          # "external" | "renderer"
    file: str
    line: int
    snippet: str


@dataclass
class Correlation:
    """Entry points and dangerous renderers found in one package."""

    target: str
    files_scanned: int = 0
    entries: list[EntryHit] = field(default_factory=list)
    flags: list[ea.FlagHit] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def entry_files(self) -> dict[str, list[EntryHit]]:
        out: dict[str, list[EntryHit]] = {}
        for hit in self.entries:
            out.setdefault(hit.file, []).append(hit)
        return out

    @property
    def risky_files(self) -> dict[str, list[ea.FlagHit]]:
        out: dict[str, list[ea.FlagHit]] = {}
        for hit in self.flags:
            out.setdefault(hit.file, []).append(hit)
        return out

    @property
    def external_entries(self) -> list[EntryHit]:
        return [e for e in self.entries if e.origin == "external"]


def find_entry_points(file_path: str, src: str) -> list[EntryHit]:
    """Every entry point in one source text."""
    hits: list[EntryHit] = []
    for eid, pattern, origin in _COMPILED:
        for match in pattern.finditer(src):
            hits.append(EntryHit(
                id=eid,
                origin=origin,
                file=file_path,
                line=ea._line_of(src, match.start()),
                snippet=ea._snippet(src, match.start(), match.end()),
            ))
    return hits


def correlate(target: str) -> Correlation:
    """Scan one package once, collecting both entry points and flags.

    A single pass on purpose: Phase 422's ``audit_package`` already walks
    every source, and walking twice would double the cost of the only
    expensive step in this layer (reading an asar).
    """
    result = Correlation(target=target)
    try:
        if ea.os.path.isdir(target):
            sources = ea.iter_dir_sources(target)
        elif ea.os.path.isfile(target):
            sources = ea.iter_asar_sources(target)
        else:
            result.errors.append(f"not a file or directory: {target}")
            return result
    except (ea.AsarError, OSError) as exc:
        result.errors.append(f"read: {exc}")
        return result

    try:
        for path, src, _truncated in sources:
            result.files_scanned += 1
            result.entries.extend(find_entry_points(path, src))
            result.flags.extend(ea.find_risky_flags(path, src))
    except (ea.AsarError, OSError) as exc:
        result.errors.append(f"read: {exc}")
    return result


# ---------------------------------------------------------------------------
# Tiers
# ---------------------------------------------------------------------------

#: The claim each tier licenses, in words a reader can check.
TIER_SAME_FILE = "same-file"
TIER_APP_WIDE = "app-wide"

_TIER_CLAIM = {
    TIER_SAME_FILE: (
        "this module both opens a Node-capable renderer and handles an "
        "externally-supplied entry point; whether one feeds the other is "
        "not statically decidable"),
    TIER_APP_WIDE: (
        "the package registers an externally-supplied entry point AND "
        "creates a Node-capable renderer somewhere; nothing says these "
        "two pieces talk to each other"),
}


@dataclass
class CorrelatedFinding:
    """One correlated escalation path, with the tier stated."""

    tier: str
    severity: str
    entry_file: str
    entry_ids: list
    flag_file: str
    flags: dict
    claim: str
    entries: list = field(default_factory=list)
    flag_hits: list = field(default_factory=list)


def build_findings(result: Correlation) -> list:
    """Correlated findings, strongest tier first.

    A same-file pair is reported per file.  An app-wide finding is emitted
    once, and only when no same-file pair exists -- reporting both would
    double-count the same architecture and make the weaker claim look like
    a second, independent problem.
    """
    findings: list[CorrelatedFinding] = []
    risky = result.risky_files
    entry_files = result.entry_files

    for file, flag_hits in sorted(risky.items()):
        here = entry_files.get(file)
        if not here:
            continue
        external = [e for e in here if e.origin == "external"]
        # A renderer-origin entry (ipcMain) is only attacker-controlled
        # once a renderer is already compromised, so on its own it does
        # not make an escalation path from outside.
        if not external:
            continue
        flags = {h.key: h.value for h in flag_hits}
        findings.append(CorrelatedFinding(
            tier=TIER_SAME_FILE,
            severity=_severity_for_tier(TIER_SAME_FILE, flags),
            entry_file=file,
            entry_ids=sorted({e.id for e in external}),
            flag_file=file,
            flags=flags,
            claim=_TIER_CLAIM[TIER_SAME_FILE],
            entries=external,
            flag_hits=flag_hits,
        ))

    if not findings and result.external_entries and risky:
        # Weakest claim: both halves exist, in different places.  The two
        # files are named separately -- "entry_file" and "flag_file" are
        # the whole point of this tier, and reporting one of them under
        # both names would hide the fact that they are different modules.
        entries = result.external_entries
        flag_hits = [h for hs in risky.values() for h in hs]
        flags = {h.key: h.value for h in flag_hits}
        findings.append(CorrelatedFinding(
            tier=TIER_APP_WIDE,
            severity=_severity_for_tier(TIER_APP_WIDE, flags),
            entry_file=entries[0].file,
            entry_ids=sorted({e.id for e in entries}),
            flag_file=sorted(risky)[0],
            flags=flags,
            claim=_TIER_CLAIM[TIER_APP_WIDE],
            entries=entries,
            flag_hits=flag_hits,
        ))

    order = {TIER_SAME_FILE: 0, TIER_APP_WIDE: 1}
    findings.sort(key=lambda f: (order.get(f.tier, 9), f.entry_file))
    return findings


def _severity_for_tier(tier: str, flags: dict) -> str:
    """Severity is capped by the tier, because the tier IS the evidence.

    A same-file pair with Node reachable is the strongest thing static
    analysis can say, and it is still not execution -- so it tops out at
    ``high`` only when Node is actually reachable, and an app-wide pair
    never exceeds ``medium`` no matter which flags were found.
    """
    from .electron_audit import severity_for

    base, _why = severity_for(flags)
    if tier == TIER_SAME_FILE:
        return base
    # App-wide: the flags may be dangerous, but nothing connects them to
    # the entry point, so the claim cannot be as strong.
    return "medium" if base in ("high", "medium") else "low"
