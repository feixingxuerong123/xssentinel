"""JSON and CSV: the machine-readable shapes."""
from __future__ import annotations

import json

from .common import _log, scan_status


def build_json(findings: list, target: str, meta: dict) -> str:
    # Phase 411: split the count by channel.  Every entry stays in
    # `findings` (with its own `category`), so nothing disappears from the
    # export; the two counts keep "3 findings" from being read as "3 XSS".
    def _cat(f):
        return (f.data if hasattr(f, "data") else f).get("category", "xss")

    hygiene_count = sum(1 for f in findings if _cat(f) == "hygiene")
    xss_count = len(findings) - hygiene_count
    out = {
        "tool": "XSSentinel",
        "target": target,
        "generated": meta.get("generated"),
        "requests": meta.get("requests"),
        # Egress truth, not effort accounting: how many requests the scanner
        # asked for, how many never came back with a response, and the one-word
        # verdict a CI job can gate on.  See `scan_status`.
        "requests_attempted": meta.get("requests_attempted"),
        "requests_failed": meta.get("requests_failed"),
        # Phase 347: the cause next to the count.  Empty when nothing failed;
        # an entry per exception class with its first message, so a reader can
        # tell "host is down" from "a proxy intercepted the scan" without
        # re-running it.
        "request_failure_reasons": meta.get("request_failure_reasons") or [],
        # Response bodies shortened by --max-response-bytes.  A reflection that
        # sat past the cap could not be seen, so a bounded scan must be able to
        # say it was bounded.
        "responses_truncated": meta.get("responses_truncated"),
        "scan_status": scan_status(meta),
        # Imported endpoints the scope check refused to probe.  Recorded here so
        # "0 findings" cannot be read as "the whole HAR/spec was covered".
        "scope_dropped": meta.get("scope_dropped"),
        "scope_dropped_count": meta.get("scope_dropped_count"),
        "waf": meta.get("waf"),
        # Phase 293: which crawl engine actually ran ("spa" or
        # "static-fallback") and why a fallback fired.  The endpoint count
        # alone cannot tell a full browser crawl from a degraded one
        # (measured: 70-74 vs 18-22 endpoints for the same command).
        "crawl_engine": meta.get("crawl_engine"),
        "crawl_fallback_reason": meta.get("crawl_fallback_reason"),
        # Phase 298: how the crawl ended (pages crawled / failed /
        # budget-truncated / dropped by the page cap).
        "crawl_stats": meta.get("crawl_stats"),
        # Which engine actually produced these findings, and why it is not the
        # one the operator asked for.  benchmark artifacts have carried an
        # `engine` field since Phase 43; the deliverable did not, so a
        # `--async` run that fell back to sync (aiohttp missing) was
        # indistinguishable from a real async run -- same fields, same exit 0.
        "engine": meta.get("engine"),
        "engine_fallback_reason": meta.get("engine_fallback_reason"),
        # Phase 411: `xss_count` (not `finding_count`) because the MCP/REST
        # surfaces already use `finding_count` for "every entry returned".
        # Two different meanings under one name is how "3 findings" starts
        # lying; this export says exactly which channel it is counting.
        "xss_count": xss_count,
        "hygiene_count": hygiene_count,
        "findings": [f.data if hasattr(f, "data") else f for f in findings],
    }
    # Phase 20-3: include coverage data when a tracker is supplied.
    cov = meta.get("coverage")
    if cov is not None:
        try:
            out["coverage"] = cov.to_json_dict()
        except Exception as e:
            _log.debug("coverage to_json failed: %s", e)
    # Phase 176: AI narrative section (present only when --ai-report ran).
    # The html rendering is dropped -- tools consuming this file want the
    # markdown, and shipping both would double the report size for nothing.
    ai = meta.get("ai_report")
    if isinstance(ai, dict):
        out["ai_report"] = {k: v for k, v in ai.items() if k != "html"}
    return json.dumps(out, ensure_ascii=False, indent=2)


def build_csv(findings: list, target: str, meta: dict) -> str:
    """Flat CSV — handy for spreadsheets / quick triage."""
    import csv
    import io
    buf = io.StringIO()
    # Phase 411: `category` is appended, not inserted -- existing consumers
    # key on the leading column order, and a new column at the end is the
    # only additive shape.
    cols = ["type", "url", "method", "param", "context", "payload",
            "transform", "severity", "confidence", "detail", "poc_curl",
            "poc_url", "category"]
    w = csv.writer(buf)
    w.writerow(cols)
    for f in findings:
        d = f.data if hasattr(f, "data") else f
        poc = d.get("poc") or {}
        w.writerow([
            d.get("type", ""), d.get("url", ""), d.get("method", ""),
            d.get("param", ""), d.get("context", ""),
            d.get("payload", ""), ",".join(d.get("transform") or []),
            d.get("severity", ""), d.get("confidence", ""), d.get("detail", ""),
            poc.get("curl", ""), poc.get("url", ""), d.get("category", "xss"),
        ])
    return buf.getvalue()
