# -*- coding: utf-8 -*-
"""``xssentinel audit-app <path>`` -- Phase 422's CLI surface.

The Electron audit's input is a local application package, not a URL, so it
cannot be a flag on ``scan``: there is no target to send requests to and no
response to parse.  It is therefore a fifth program mode alongside
``scan`` / ``serve`` / ``selftest`` / ``mcp``.

The handler is deliberately thin.  Detection lives in
``core.electron_audit``; this module only turns an audit into output and an
exit code.  Three things it owes the caller:

* **A machine-readable form.**  ``-f json`` writes the same shape the scan
  reports use for the parts they share (``findings`` with ``severity`` /
  ``evidence_class``), so a CI job can read one field name regardless of
  which mode produced it.
* **A verdict in the exit code.**  ``0`` = nothing found, ``1`` = findings,
  ``2`` = the target could not be read.  A caller must be able to tell
  "audited and clean" from "could not audit" without parsing output --
  conflating them is how a broken path becomes a passing check.
* **Honest scope in the output.**  Every finding carries
  ``evidence_class="static-config"``.  Nothing here claims an XSS was
  demonstrated; see the module docstring for why.

Nothing is executed, no network call is made, and no file outside the given
path is read.
"""
from __future__ import annotations

import json
import os

from .cli_output import human
from .core.logger import get_logger

_log = get_logger("cli")

#: Exit codes.  ``2`` is distinct from ``1`` on purpose: "found something"
#: and "could not look" are different answers, and a CI gate that treats
#: them the same either passes a broken run or fails a clean one.
EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_UNREADABLE = 2

#: What this mode may claim.  Printed in the human output and carried on
#: every finding, so a reader of the JSON cannot mistake a configuration
#: audit for a proven exploit.
EVIDENCE_CLASS = "static-config"

#: Phase 423's tier.  Kept as its own constant rather than reused: a
#: correlated entry point is a stronger claim than a bare dangerous flag
#: and a weaker one than an observed execution, and collapsing the three
#: into one field would erase exactly the distinction a reader needs.
REACHABILITY_EVIDENCE = "entrypoint-correlated"


def _reach_row(finding) -> dict:
    """One JSON row for a correlated escalation path."""
    return {
        "type": "electron_entrypoint_correlation",
        "tier": finding.tier,
        "severity": finding.severity,
        "confidence": "medium",
        "evidence_class": REACHABILITY_EVIDENCE,
        "entry_file": finding.entry_file,
        "entry_ids": finding.entry_ids,
        "flag_file": finding.flag_file,
        "flags": finding.flags,
        "claim": finding.claim,
        "entries": [{"id": e.id, "origin": e.origin, "file": e.file,
                     "line": e.line, "snippet": e.snippet}
                    for e in finding.entries[:8]],
    }


def format_reachability(reach, findings: list) -> str:
    """Human output for the correlation section.

    Says plainly what was NOT proven.  A reader who sees an entry point
    and a dangerous flag in one file will otherwise assume the tool
    traced the path between them, and it did not.
    """
    lines = ["[*] entry-point correlation (Phase 423)"]
    lines.append(f"[*] {len(reach.entries)} entry-point reference(s), "
                 f"{len(reach.external_entries)} externally reachable")

    if not findings:
        lines.append("[+] no externally reachable entry point correlates "
                     "with a dangerous renderer")
        lines.append(f"[*] evidence class: {REACHABILITY_EVIDENCE}")
        return "\n".join(lines)

    for finding in findings:
        lines.append(f"[+] {finding.tier} / {finding.severity}")
        lines.append(f"    entry: {finding.entry_file} "
                     f"[{', '.join(finding.entry_ids)}]")
        lines.append(f"    flags: {finding.flag_file} "
                     f"{finding.flags}")
        lines.append(f"    claim: {finding.claim}")
        for entry in finding.entries[:3]:
            lines.append(f"      L{entry.line} [{entry.id}] "
                         f"{entry.snippet[:88]}")

    lines.append("")
    lines.append(f"[*] {len(findings)} correlated path(s)")
    lines.append(f"[*] evidence class: {REACHABILITY_EVIDENCE} -- the "
                 "entry point and the dangerous renderer were found in the "
                 "same analysis; whether bytes flow from one to the other "
                 "is NOT established (the deep-link handler is injected at "
                 "runtime, so no static reader can follow it)")
    return "\n".join(lines)


def _finding_from_hits(file: str, hits: list, severity: str,
                       rationale: str) -> dict:
    """One report row per file, carrying every risky flag found in it.

    Grouped per file because that is the unit a reviewer acts on: "this
    window-creation site disables these protections".  One row per flag
    would turn a single misconfigured window into five rows and bury the
    one that matters.
    """
    return {
        "type": "electron_webpreferences",
        "severity": severity,
        "confidence": "high",
        "evidence_class": EVIDENCE_CLASS,
        "file": file,
        "flags": {h.key: h.value for h in hits},
        "detail": rationale,
        "locations": [{"file": h.file, "line": h.line, "key": h.key,
                       "snippet": h.snippet} for h in hits],
    }


def _by_line(locations: list) -> dict:
    """Group hit locations by line number, preserving first-seen order."""
    out: dict = {}
    for loc in locations:
        out.setdefault(loc["line"], []).append(loc)
    return out


def build_findings(audit) -> list:
    """Turn an :class:`ElectronAudit` into report rows, worst first."""
    from .core.electron_audit import severity_for

    rows = []
    for file, hits in audit.risky_files.items():
        flags = {h.key: h.value for h in hits}
        severity, rationale = severity_for(flags)
        rows.append(_finding_from_hits(file, hits, severity, rationale))

    order = {"high": 0, "medium": 1, "low": 2}
    rows.sort(key=lambda r: (order.get(r["severity"], 3), r["file"]))
    return rows


def format_human(target: str, audit, findings: list) -> str:
    """Terminal output.  Says what was NOT covered as well as what was."""
    lines = []
    lines.append(f"[*] Electron client audit: {target}")
    lines.append(f"[*] scanned {audit.files_scanned} source file(s)")

    if audit.files_truncated:
        # A capped read must never read as a clean scan.
        lines.append(
            f"[!] {audit.files_truncated} file(s) exceeded the "
            f"{_max_mb()} MB read cap and were only partially scanned")

    for err in audit.errors:
        lines.append(f"[!] {err}")

    if not findings:
        if not audit.errors:
            lines.append("[+] no risky webPreferences found")
        lines.append(f"[*] evidence class: {EVIDENCE_CLASS} -- this is a "
                     "configuration audit, not a proven XSS")
        return "\n".join(lines)

    by_sev = {}
    for row in findings:
        by_sev.setdefault(row["severity"], []).append(row)

    for sev in ("high", "medium", "low"):
        rows = by_sev.get(sev)
        if not rows:
            continue
        lines.append(f"[+] {sev}: {len(rows)} file(s)")
        for row in rows:
            flags = ", ".join(f"{k}={str(v).lower()}"
                              for k, v in sorted(row["flags"].items()))
            lines.append(f"    {row['file']}")
            lines.append(f"      {flags}")
            lines.append(f"      {row['detail']}")
            # Minified bundles put a whole webPreferences object on ONE line,
            # so several flags in one window share a line number.  Printing
            # a snippet per hit repeats the same text three times and buries
            # the difference.  One snippet per distinct line, with the flags
            # found there named alongside it.
            for line_no, group in _by_line(row["locations"]).items():
                names = ", ".join(sorted({g["key"] for g in group}))
                lines.append(f"      L{line_no} [{names}]: "
                             f"{group[0]['snippet'][:92]}")

    lines.append("")
    lines.append(f"[*] {len(findings)} file(s) with risky webPreferences "
                 f"({_sev_summary(findings)})")
    lines.append(f"[*] evidence class: {EVIDENCE_CLASS} -- a dangerous "
                 "webPreferences means the renderer CAN escalate; it does "
                 "not prove attacker-controlled bytes reach it")
    return "\n".join(lines)


def _max_mb() -> int:
    from .core.electron_audit import _MAX_SOURCE_BYTES
    return max(1, _MAX_SOURCE_BYTES // (1024 * 1024))


def _sev_summary(findings: list) -> str:
    counts = {}
    for row in findings:
        counts[row["severity"]] = counts.get(row["severity"], 0) + 1
    return ", ".join(f"{n} {sev}" for sev, n in
                     sorted(counts.items(), key=lambda kv: -kv[1]))


def run_audit_app(args) -> int:
    """``xssentinel audit-app <path>`` -- audit one application package.

    ``--reachability`` adds Phase 423's entry-point correlation as a
    SECOND section.  It does not replace the webPreferences findings:
    "this renderer can escalate" and "an entry point exists that might
    feed it" are different claims with different evidence classes, and
    merging them would lose the distinction the project already drew for
    DOM reachability (Phase 265).
    """
    from .core.electron_audit import audit_package

    target = getattr(args, "audit_app", None)
    if not target:
        _log.error("audit-app needs a path to an .asar file or an "
                   "unpacked app directory")
        return EXIT_UNREADABLE

    if not os.path.exists(target):
        _log.error("no such file or directory: %s", target)
        return EXIT_UNREADABLE

    audit = audit_package(target)

    if audit.errors and not audit.hits:
        # Unreadable: a caller must not read "no findings" out of this.
        for err in audit.errors:
            _log.error("%s", err)
        print(f"[!] could not audit {target}: {'; '.join(audit.errors)}")
        return EXIT_UNREADABLE

    findings = build_findings(audit)

    reach = None
    reach_findings = []
    if getattr(args, "reachability", False):
        from .core import electron_reachability as er
        reach = er.correlate(target)
        reach_findings = er.build_findings(reach)

    fmt = getattr(args, "format", None) or "text"
    out_path = getattr(args, "output", None)

    if fmt == "json":
        payload = {
            "target": target,
            "mode": "audit-app",
            "evidence_class": EVIDENCE_CLASS,
            "files_scanned": audit.files_scanned,
            "files_truncated": audit.files_truncated,
            "errors": audit.errors,
            "findings": findings,
            "finding_count": len(findings),
        }
        if reach is not None:
            payload["reachability"] = {
                "evidence_class": REACHABILITY_EVIDENCE,
                "entries_found": len(reach.entries),
                "external_entries": len(reach.external_entries),
                "findings": [_reach_row(f) for f in reach_findings],
                "finding_count": len(reach_findings),
            }
        text = json.dumps(payload, ensure_ascii=False, indent=2)
        if out_path:
            try:
                with open(out_path, "w", encoding="utf-8") as fh:
                    fh.write(text)
                print(f"[+] report written: {out_path}", file=human())
            except OSError as exc:
                _log.error("cannot write %s: %s", out_path, exc)
                return EXIT_UNREADABLE
        else:
            print(text)
    else:
        body = format_human(target, audit, findings)
        if reach is not None:
            body += "\n\n" + format_reachability(reach, reach_findings)
        print(body)
        if out_path:
            try:
                with open(out_path, "w", encoding="utf-8") as fh:
                    fh.write(body)
                print(f"[+] report written: {out_path}", file=human())
            except OSError as exc:
                _log.error("cannot write %s: %s", out_path, exc)
                return EXIT_UNREADABLE

    return EXIT_FINDINGS if findings else EXIT_CLEAN
