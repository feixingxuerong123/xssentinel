"""The human-facing HTML report."""
from __future__ import annotations

from ..findings import (CATEGORY_HYGIENE, EVIDENCE_OOB, finding_category,
                       split_finding_counts)
from ..report_theme import (BRAND_SVG, base_css, interactive_js,
                           theme_boot_script, theme_toggle_button)
from .common import _esc, _log, _safe_url, _sink_suffix, scan_status


def build_html(findings: list, target: str, meta: dict) -> str:
    # Egress status, stated once at the top of the human deliverable.  A reader
    # who sees only "0 findings" cannot tell a hardened target from one that was
    # never reached, and that distinction is the whole point of the counters in
    # `Requester._send`.  Rendered as a standalone banner (not buried in the
    # header meta line) so a degraded scan is the FIRST thing on the page.
    _st = scan_status(meta)
    _att, _fail = meta.get("requests_attempted"), meta.get("requests_failed")
    status_banners = (
        "" if _st in ("completed", "unknown") else
        f'<div class="banner banner-crit"><b>SCAN INCOMPLETE ({_esc(_st)}): '
        f'{_fail if _fail is not None else "?"} of '
        f'{_att if _att is not None else "?"} requests never received a response. '
        'Zero findings in this report is not evidence of absence.</b></div>')
    # A bounded read is a DIFFERENT blind spot from a missing response, and it
    # used to be invisible here: `responses_truncated` had exactly one consumer
    # in the whole codebase -- the JSON at `build_json` -- so a report handed to
    # a client said nothing about bodies it had only half looked at, while the
    # machine-readable sibling did.  Deliberately not folded into `scan_status`:
    # every endpoint WAS reached and answered here, so calling that "partial"
    # would move the exit code of an otherwise-complete scan.  `--truncation-hint`
    # is unrelated (it shortens the request body we send, not what we read back).
    _trunc = meta.get("responses_truncated")
    if _trunc:
        status_banners += (
            f'<div class="banner"><b>BOUNDED READ: {_trunc} response(s) exceeded '
            '--max-response-bytes, so only their leading bytes were examined. '
            'A reflection past that point was not testable in this run.</b></div>')
    # Phase 297: a degraded crawl changes what "0 findings" means.  The
    # browser path discovers 70-74 endpoints on a real SPA; the static BFS
    # fallback 18-22.  Until this banner existed the JSON had the field
    # (Phase 293) but the human deliverable said nothing.
    _cfr = meta.get("crawl_fallback_reason")
    _ceng = meta.get("crawl_engine")
    _cs = meta.get("crawl_stats") or {}
    _crawl_meta = ""
    if _ceng:
        _crawl_meta = f" · Crawl: {_esc(_ceng)}"
        if _cs:
            _bits = [f"{_cs.get('pages_crawled', 0)} pages"]
            if _cs.get("pages_goto_failed"):
                _bits.append(f"{_cs['pages_goto_failed']} failed")
            if _cs.get("pages_budget_truncated"):
                _bits.append(f"{_cs['pages_budget_truncated']} truncated")
            if _cs.get("pages_dropped_by_cap"):
                _bits.append(
                    f"{_cs['pages_dropped_by_cap']} dropped "
                    f"(cap {_cs.get('max_total_pages')})")
            _crawl_meta += " (" + ", ".join(_bits) + ")"
    if _cfr:
        status_banners += (
            f'<div class="banner banner-crit"><b>DEGRADED CRAWL: {_esc(_ceng or "static-fallback")} '
            f'({_esc(_cfr)}). The endpoint set came from the static BFS and is '
            'much smaller than a full browser crawl -- treat the coverage as partial.</b></div>')
    # Which engine ran.  A `--async` run whose aiohttp is missing falls back
    # to sync (cli_runner._note_async_unavailable); until this banner the
    # human deliverable said nothing about it, so the operator compared a
    # sync result against an async baseline and saw a detection difference
    # that was really an engine difference.  Silent on a clean run: a banner
    # on every sync report would be noise.
    _efr = meta.get("engine_fallback_reason")
    if _efr:
        status_banners += (
            f'<div class="banner banner-crit"><b>ENGINE FALLBACK: this report '
            f'came from the SYNC engine, not the async engine requested '
            f'({_esc(_efr)}). Concurrency and wall-clock are the sync '
            'pipeline\'s, so do not compare these numbers with an async '
            'baseline.</b></div>')
    # Phase 20-3: coverage section (when a coverage tracker is supplied).
    coverage_section = ""
    cov = meta.get("coverage")
    if cov is not None:
        try:
            coverage_section = cov.to_html()
        except Exception as e:
            _log.debug("coverage to_html failed: %s", e)
            coverage_section = ""
    # Compliance badges lookup is module-level (avoid re-importing inside the
    # per-finding loop).
    comp_mod = None
    try:
        from .. import compliance as comp_mod
    except Exception as e:
        _log.debug("compliance module unavailable: %s", e)
        comp_mod = None
    # Sorting weights, baked into cells as data-val so the client sort stays
    # a dumb numeric/text compare: severity ranks worst-first, confidence
    # ranks most-certain-first, headless ranks strongest-evidence-first.
    _SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    _CONF_RANK = {"certain": 0, "high": 1, "firm": 2, "medium": 3,
                  "low": 4, "info": 5}
    _HEAD_RANK = {"browser executed": 0, "browser did NOT reproduce": 1,
                  "browser errored": 2, "no browser check": 3}
    rows = []
    for i, f in enumerate(findings, 1):
        d = f.data if hasattr(f, "data") else f
        sev = d.get("severity", "info")
        hclass = {"critical": "sev-crit", "high": "sev-high", "medium": "sev-med", "low": "sev-low"}.get(sev, "sev-info")
        headless = d.get("headless") or {}
        # Three states, named.  `confirmed: False` used to render as "not fired"
        # whether or not the browser ever looked, which told the reader "we
        # checked and it is quiet" when the truth was "we could not check".
        _out = headless.get("outcome") or (
            "fired" if headless.get("confirmed")
            else "unavailable" if not headless.get("available")
            else "not-fired")
        hstatus = {"fired": "browser executed",
                   "not-fired": "browser did NOT reproduce",
                   "errored": "browser errored",
                   "unavailable": "no browser check"}.get(_out, "n/a")
        # A stated tier outranks this inferred phrase.  An out-of-band callback
        # finding has no headless dialog to report and would otherwise read
        # "no browser check" in the same row that says the victim browser
        # fetched the URL -- the two lines would contradict each other, and the
        # weaker one would win in whoever's triage is skimming the column.
        if d.get("evidence_class") == EVIDENCE_OOB:
            hstatus = "executed out-of-band (callback hit, no dialog check)"
        poc = d.get("poc") or {}
        # One stable DOM id per copyable artifact: the shared interactive JS
        # copies by id, so no report data ever flows through the script.
        _copy_p = f'f{i}-payload' if d.get("payload") else ""
        payload_cell = ""
        if _copy_p:
            payload_cell = (
                f'<code id="{_copy_p}">{_esc(d.get("payload"))}</code>'
                f'<button class="copybtn" type="button" data-copy="{_copy_p}">'
                f'copy</button>')
        poc_curl = _esc(poc.get("curl", ""))
        poc_html = _esc(poc.get("html", ""))
        # Phase 23-2: only render http(s) URLs as clickable links.  A
        # ``javascript:`` payload would otherwise turn the report's own
        # <a href="javascript:..."> into an XSS vector against the report
        # reader.  Non-http(s) URLs are shown as escaped plain text.
        raw_poc_url = poc.get("url", "")
        safe_poc_url = _esc(_safe_url(raw_poc_url))
        poc_cell = ""
        if safe_poc_url:
            poc_cell += f'<a href="{safe_poc_url}" target="_blank" rel="noopener noreferrer">open URL</a><br>'
        elif raw_poc_url:
            # Non-http(s) scheme: display as escaped text, NOT a link.
            poc_cell += f'<code>{_esc(raw_poc_url)}</code><br>'
        if poc_curl:
            _copy_c = f'f{i}-curl'
            poc_cell += (f'<code id="{_copy_c}">{poc_curl}</code>'
                         f'<button class="copybtn" type="button" '
                         f'data-copy="{_copy_c}">copy</button>')
        if poc_html:
            poc_cell += (f'<details><summary>HTML PoC</summary>'
                         f'<pre>{poc_html}</pre></details>')
        # Compliance badges (Phase 14b): show the primary CWE/OWASP IDs.
        compliance_badges = ""
        if comp_mod is not None:
            try:
                entries = comp_mod.compliance_for_finding(d)
                if entries:
                    # Show only the short IDs (CWE-79, A03:2021, etc.)
                    short_ids = [e["requirement_id"] for e in entries[:3]]
                    compliance_badges = (
                        '<div class="comp-badges">'
                        + " ".join(f'<span class="badge">{_esc(r)}</span>' for r in short_ids)
                        + "</div>"
                    )
            except Exception as e:
                _log.debug("compliance lookup failed for finding %d: %s", i, e)
        # Phase 46 (pentest-readiness): the HTML report is THE client
        # deliverable -- render the CVSS v3.1 score/vector (already
        # computed into each finding by attach_pocs) next to the severity,
        # and embed the headless-confirmation screenshot when present.
        sev_cell = _esc(d.get('severity'))
        if d.get("cvss_score") is not None:
            sev_cell += (f'<div class="cvss"><b>{_esc(d.get("cvss_score"))}</b>'
                         f' <code>{_esc(d.get("cvss_vector") or "")}</code></div>')
        # How sure we are, stated next to how bad it would be.  Severity and
        # confidence were the same word for the same reason a client mis-triages:
        # a browser-refuted finding looked exactly as loud as a browser-executed
        # one.  `evidence_class` names the strongest class actually obtained; the
        # PoC replay verdict rides along because a PoC that does not replay is a
        # different deliverable from one that does, and that fact used to live
        # only in the optional --poc-dir INDEX.md.
        _cls = d.get("evidence_class")
        _ev = d.get("evidence")
        _bits = []
        if _cls:
            _bits.append(f'evidence: {_esc(_cls)}')
        if _ev:
            # A different thing from the tier: the text that proves the
            # reflection.  Clip BEFORE escaping -- slicing an escaped string can
            # cut `&amp;` in half and emit broken markup into the deliverable.
            _bits.append(f'excerpt: {_esc(str(_ev)[:160])}')
        _cf = d.get("confidence")
        if _cf:
            _bits.append(f'confidence: {_esc(_cf)}')
        # Phase 188: kxss-style triage -- which meta characters the server
        # left RAW for this reflection.  Metadata from the sandwich profile;
        # `raw=` is the actionable half.
        _rm = d.get("reflected_meta")
        if _rm:
            _bits.append(f'reflected meta: {_esc(_rm)}')
        _pv = d.get("poc_verified")
        if _pv is True:
            _bits.append("PoC replay: verified")
        elif _pv is False:
            _bits.append("PoC replay: DID NOT replay (treat as unproven)")
        if _bits:
            sev_cell += '<div class="evid">' + "<br>".join(_bits) + "</div>"
        # Phase 250: for stored/second-order findings the payload EXECUTES on
        # the viewer page, not on the injected URL -- the operator needs that
        # URL to reproduce.  It lives in proof["viewer_url"] (the JSON export
        # ships it; the HTML summary dropped it, leaving only the detail text).
        viewer_html = ""
        # Phase 414: `proof` is not always a dict.  `dom_dynamic_finding`
        # stores the bare probe marker there (a str), so the old
        # `(d.get("proof") or {}).get(...)` raised AttributeError on every
        # scan with a DOM finding -- and the CLI reported it as a write
        # failure with exit 3 and no HTML file.  Same idiom as burp.py.
        _proof = d.get("proof")
        _pv = (_proof.get("viewer_url") if isinstance(_proof, dict) else None)
        if isinstance(_pv, str) and _pv:
            viewer_html = (f'<div class="evid">viewer (where the payload '
                           f'executed): <code>{_esc(_pv)}</code></div>')
        shot_html = ""
        shot = (headless or {}).get("screenshot_b64")
        if headless and headless.get("confirmed") and shot:
            shot_html = (f'<details class="shot"><summary>screenshot '
                         f'(headless confirmation)</summary>'
                         f'<img src="data:image/png;base64,{shot}" '
                         f'alt="execution screenshot" style="max-width:320px;'
                         f'border:1px solid var(--border);border-radius:4px"></details>')
        # data-sev / data-type drive the toolbar filters; the per-cell
        # data-val weights drive column sorting.  With JS disabled the rows
        # render identically -- the attributes are inert metadata.
        # Phase 411: the category badge is the visible half of the hygiene
        # channel -- same table, visibly not an XSS claim.
        _catv = finding_category(d)
        cat_badge = ('<span class="badge badge-hygiene">hygiene</span>'
                     if _catv == CATEGORY_HYGIENE else "")
        rows.append(f"""
        <tr class="{hclass}" data-sev="{_esc(sev)}" data-type="{_esc(d.get('type'))}" data-category="{_esc(_catv)}">
          <td>{i}</td>
          <td>{_esc(d.get('type'))}{cat_badge}</td>
          <td>{_esc(d.get('url'))}</td>
          <td>{_esc(d.get('method'))}</td>
          <td>{_esc(d.get('param'))}</td>
          <td>{_esc(d.get('context'))}{_sink_suffix(d)}</td>
          <td>{payload_cell or '&mdash;'}</td>
          <td>{_esc(','.join(d.get('transform') or []))}</td>
          <td class="sev-cell" data-val="{_SEV_RANK.get(sev, 9)}">{sev_cell}</td>
          <td data-val="{_CONF_RANK.get(str(d.get('confidence', '')), 9)}">{_esc(d.get('confidence'))}</td>
          <td data-val="{_HEAD_RANK.get(hstatus, 9)}">{_esc(hstatus)}</td>
          <td>{_esc(d.get('detail'))}{compliance_badges}{viewer_html}{shot_html}</td>
          <td class="poc">{poc_cell}</td>
        </tr>""")
    rows_html = "\n".join(rows) if rows else \
        '<tr><td colspan="13">No vulnerabilities found.</td></tr>'

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        d = f.data if hasattr(f, "data") else f
        s = d.get("severity")
        if s in counts:
            counts[s] += 1
    total = len(findings)
    # Phase 411: two channels, counted separately.  `hygiene` findings are
    # page-configuration notes (TT no_policy / policy_unused); they remain in
    # the table -- dropping them would hide a real hardening gap -- but they
    # are never counted as XSS findings.
    # Channel split via findings.finding_category -- one definition, four
    # readers (Phase 421).  A local copy here is how the two report modules
    # ended up with identically-named `_cat` helpers in the first place.
    _, hygiene_total = split_finding_counts(findings)

    # Triage chrome -- severity chips + type select + text search + sort.
    # Progressive enhancement only: rendered when there is something to
    # triage, inert without JS, and absent from the zero-findings shell so
    # a clean report stays a quiet one.
    toolbar_html = ""
    sevbar_html = ""
    if total:
        _types = sorted({(f.data if hasattr(f, "data") else f).get("type", "?")
                         for f in findings})
        type_options = "".join(
            f'<option value="{_esc(t)}">{_esc(t)}</option>' for t in _types)
        chips = "".join(
            f'<button class="chip" type="button" data-sev="{s}" '
            f'aria-pressed="true"><i aria-hidden="true"></i>{label}&nbsp;'
            f'<b>{counts[s]}</b></button>'
            for s, label in (("critical", "Critical"), ("high", "High"),
                             ("medium", "Medium"), ("low", "Low")))
        toolbar_html = f"""
<div class="toolbar" role="group" aria-label="Findings filters">
  <div class="chips">{chips}</div>
  <select id="typeFilter" aria-label="Filter by finding type">
    <option value="">All types ({total})</option>{type_options}
  </select>
  <input id="searchBox" type="search" placeholder="Filter by text: URL, payload, detail..." aria-label="Search findings">
  <button id="resetFilters" class="btn" type="button">Reset</button>
  <span id="visCount" class="viscount" aria-live="polite"></span>
</div>"""
        # One stacked bar, four segments -- the shape of the risk in a
        # single glance before any table row is read.
        segments = "".join(
            f'<span class="sb-{k}" style="width:{counts[k] / total * 100:.2f}%"></span>'
            for k in ("critical", "high", "medium", "low") if counts[k])
        legend = "".join(
            f'<span><i class="sb-{k}"></i>{label} {counts[k]}</span>'
            for k, label in (("critical", "Critical"), ("high", "High"),
                             ("medium", "Medium"), ("low", "Low"))
            if counts[k])
        sevbar_html = (f'<div class="sevbar-wrap">'
                       f'<div class="sevbar" role="img" '
                       f'aria-label="Severity distribution">{segments}</div>'
                       f'<div class="sevbar-legend">{legend}</div></div>')

    # Compliance summary table (Phase 14b).
    compliance_section = ""
    try:
        from .. import compliance as comp_mod
        compliance_html = comp_mod.compliance_table_html(findings)
        if compliance_html and "<table" in compliance_html:
            compliance_section = (
                '<section class="compliance-section">'
                '<h2>Compliance Mapping</h2>'
                + compliance_html +
                '</section>'
            )
    except Exception as e:
        _log.debug("compliance section build failed: %s", e)

    # Remediation advice (Phase 20): actionable fix per finding type.
    remediation_section = ""
    try:
        from .. import fix_advice
        remediation_section = fix_advice.advice_summary_html(findings)
    except Exception as e:
        _log.debug("remediation section build failed: %s", e)

    # Phase 176: AI narrative section, present only when --ai-report ran.  Its
    # HTML is produced by report_ai (already escaped there: the text is full of
    # live payloads, so the report itself must not become a vector).
    ai_section = ""
    try:
        from .. import report_ai
        ai_section = report_ai.ai_section_html(meta.get("ai_report"))
    except Exception as e:
        _log.debug("ai section build failed: %s", e)

    # Phase 411: the hygiene count gets its own card (and only when non-zero)
    # so "3 findings" can never be read as "3 XSS" on a page whose three
    # entries are one real flow plus two TT configuration notes.
    hygiene_card = (
        f'<div class="card hygiene"><div class="n">{hygiene_total}</div>'
        f'<div class="lbl">Hygiene</div></div>'
        if hygiene_total else "")

    return f"""<!doctype html>
<html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>XSSentinel Report</title>
{theme_boot_script()}
<style>{base_css()}</style>
</head>
<body>
<header><h1>{BRAND_SVG}XSSentinel &mdash; XSS Detection Report</h1>
<div class="head-tools">{theme_toggle_button()}</div>
<div class="meta">Target: {_esc(target)} · Generated: {_esc(meta.get('generated'))} · Requests: {_esc(meta.get('requests'))} · WAF: {_esc(meta.get('waf') or 'none detected')} · Engine: {_esc(meta.get('engine') or 'sync')} · Status: {_esc(_st)}{_crawl_meta}</div>
</header>
{status_banners}
<div class="summary">
  <div class="card crit"><div class="n">{counts['critical']}</div><div class="lbl">Critical</div></div>
  <div class="card high"><div class="n">{counts['high']}</div><div class="lbl">High</div></div>
  <div class="card med"><div class="n">{counts['medium']}</div><div class="lbl">Medium</div></div>
  <div class="card low"><div class="n">{counts['low']}</div><div class="lbl">Low</div></div>
  {hygiene_card}
</div>
{sevbar_html}
{ai_section}
{compliance_section}
{toolbar_html}
<div class="table-wrap">
<table>
<thead><tr><th data-key="#">#</th><th data-key="type">Type</th><th data-key="url">URL</th><th data-key="method">Method</th><th data-key="param">Param</th><th data-key="context">Context</th><th data-key="payload">Payload</th><th data-key="transform">Transform</th><th data-key="severity">Severity</th><th data-key="confidence">Confidence</th><th data-key="headless">Headless</th><th data-key="detail">Detail</th><th>PoC</th></tr></thead>
<tbody>
{rows_html}
</tbody>
</table>
</div>
{remediation_section}
{coverage_section}
<footer>Generated by XSSentinel. Use only on systems you are authorized to test.</footer>
{interactive_js()}
</body></html>"""
