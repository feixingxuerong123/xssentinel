"""Markdown for PR comments and tickets."""
from __future__ import annotations

from ..findings import CATEGORY_HYGIENE, finding_category
from .common import _log


def _md_cell(s) -> str:
    """Make a string safe inside a GFM table cell.

    A raw ``|`` spawns a column, a raw newline spawns a row, and a
    backtick closes the inline code span the cell is wrapped in -- a
    reflected payload that rides the URL (path/header findings) carries
    all three, and the summary table it lands in is the client-facing
    deliverable.
    """
    return (str(s).replace("\\", "\\\\").replace("|", "\\|")
            .replace("`", "'").replace("\r", " ").replace("\n", " "))


def _md_fence(*blocks: str) -> str:
    """A code fence LONGER than any backtick run in the block contents.

    A payload containing ``` would close a fixed three-backtick fence and
    render the rest of the payload as live markdown -- the scan report
    injected by the very payloads it reports.  GFM closes a fence on a
    run of AT LEAST the opening length, so longest_run + 1 can never be
    closed by the content.
    """
    longest = 0
    for block in blocks:
        run = 0
        for ch in str(block):
            run = run + 1 if ch == "`" else 0
            if run > longest:
                longest = run
    return "`" * max(3, longest + 1)


def build_markdown(findings: list, target: str, meta: dict) -> str:
    """Markdown format for GitHub PR comments / issue tracking.

    Produces a concise summary table + per-finding detail sections,
    suitable for posting as a PR comment via GitHub Actions.
    """
    # Phase 176: AI narrative section, present only when --ai-report ran.
    ai_section = ""
    try:
        from .. import report_ai
        ai_section = report_ai.ai_section_markdown(meta.get("ai_report"))
    except Exception as e:
        _log.debug("ai markdown section build failed: %s", e)

    if not findings:
        return (
            f"# XSSentinel Scan Report\n\n"
            f"**Target:** {target}  \n"
            f"**Generated:** {meta.get('generated', '')}  \n"
            f"**Requests:** {meta.get('requests', 0)}  \n"
            f"**WAF:** {meta.get('waf', 'none detected')}\n\n"
            f"## Results\n\n"
            f"No XSS vulnerabilities found. ✅\n"
            + (f"\n{ai_section}" if ai_section else "")
        )

    # Summary counts.
    # Phase 411/421: split the two channels before counting.  A PR comment that
    # says "3 findings" when one is a real flow and two are TT configuration
    # notes is the exact ambiguity this channel exists to remove.
    xss_findings = [f for f in findings
                    if finding_category(f) != CATEGORY_HYGIENE]
    hygiene_findings = [f for f in findings
                        if finding_category(f) == CATEGORY_HYGIENE]
    by_severity: dict[str, int] = {}
    by_type: dict[str, int] = {}
    for f in xss_findings:
        d = f.data if hasattr(f, "data") else f
        sev = d.get("severity", "info")
        ftype = d.get("type", "unknown")
        by_severity[sev] = by_severity.get(sev, 0) + 1
        by_type[ftype] = by_type.get(ftype, 0) + 1

    sev_summary = " · ".join(
        f"**{sev}**: {count}" for sev, count in sorted(by_severity.items())
    )
    type_summary = " · ".join(
        f"`{ftype}`: {count}" for ftype, count in sorted(by_type.items())
    )

    # Summary table.
    lines: list[str] = [
        "# XSSentinel Scan Report\n",
        f"**Target:** {target}  ",
        f"**Generated:** {meta.get('generated', '')}  ",
        f"**Requests:** {meta.get('requests', 0)}  ",
        f"**WAF:** {meta.get('waf', 'none detected')}  ",
        f"**Findings:** {len(xss_findings)} ({sev_summary})"
        + (f" + {len(hygiene_findings)} hygiene note(s)"
           if hygiene_findings else "")
        + "\n",
        f"**By type:** {type_summary}\n",
    ]
    # AI narrative goes right after the summary block, before the raw table:
    # the reader gets the explanation before the evidence dump.
    if ai_section:
        lines.append(ai_section)
    lines.extend([
        "## Summary Table\n",
        "| # | Severity | Type | URL | Param | Context |",
        "|---|----------|------|-----|-------|---------|",
    ])

    for i, f in enumerate(xss_findings, 1):
        d = f.data if hasattr(f, "data") else f
        sev = d.get("severity", "info")
        ftype = d.get("type", "?")
        url = d.get("url", "")
        param = d.get("param") or "-"
        context = d.get("context", "-")
        # Truncate URL for table readability.
        url_short = url if len(url) <= 60 else url[:57] + "..."
        lines.append(
            f"| {i} | {_md_cell(sev)} | {_md_cell(ftype)} | "
            f"`{_md_cell(url_short)}` | "
            f"{_md_cell(param)} | {_md_cell(context)} |"
        )

    # Per-finding detail sections.
    lines.append("\n## Details\n")
    for i, f in enumerate(xss_findings, 1):
        d = f.data if hasattr(f, "data") else f
        sev = d.get("severity", "info")
        ftype = d.get("type", "?")
        url = d.get("url", "")
        method = d.get("method", "GET")
        param = d.get("param") or "(none)"
        context = d.get("context", "-")
        payload = d.get("payload") or ""
        detail = d.get("detail") or d.get("evidence") or ""
        poc = d.get("poc") or {}
        poc_curl = poc.get("curl", "")

        lines.append(f"### {i}. [{sev.upper()}] {ftype} on `{param}`\n")
        lines.append(f"- **URL:** `{url}`")
        lines.append(f"- **Method:** `{method}`")
        lines.append(f"- **Parameter:** `{param}`")
        lines.append(f"- **Context:** `{context}`")
        if payload:
            fence = _md_fence(payload)
            lines.append("- **Payload:**")
            lines.append(f"  {fence}")
            lines.append(f"  {payload}")
            lines.append(f"  {fence}")
        if detail:
            lines.append(f"- **Detail:** {_md_cell(detail)}")
        if poc_curl:
            fence = _md_fence(poc_curl)
            lines.append("- **PoC (curl):**")
            lines.append(f"  {fence}bash")
            lines.append(f"  {poc_curl}")
            lines.append(f"  {fence}")
        lines.append("")

    # Phase 411: hygiene notes get their own section, after the XSS detail,
    # explicitly labelled as configuration observations.
    if hygiene_findings:
        lines.append("\n## Hygiene Notes\n")
        lines.append("Page-configuration observations — not XSS findings.\n")
        for f in hygiene_findings:
            d = f.data if hasattr(f, "data") else f
            lines.append(
                f"- **{_md_cell(d.get('type', '?'))}** on "
                f"`{_md_cell(d.get('url', ''))}`: "
                f"{_md_cell(d.get('detail') or '')}")
        lines.append("")

    return "\n".join(lines)
