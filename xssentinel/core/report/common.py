"""Shared helpers for every report format (escaping, URL safety, interop type names, scan status)."""
from __future__ import annotations

import html
import re

from ..logger import get_logger


_log = get_logger("report")


def _esc(s) -> str:
    return html.escape(str(s)) if s is not None else ""


def _safe_url(url: str) -> str:
    """Return the URL if it uses a safe http(s) scheme, else "".

    Prevents the report itself from becoming an XSS vector: a finding
    whose payload is ``javascript:alert(...)`` would otherwise be written
    into ``<a href="javascript:...">`` and execute when a reviewer clicks
    the link in the HTML report.  Only http/https URLs are rendered as
    clickable links; everything else is returned as empty so the caller
    falls back to displaying the raw (escaped) text.
    """
    if not url:
        return ""
    s = str(url).strip()
    low = s.lower()
    if low.startswith("http://") or low.startswith("https://"):
        return s
    return ""


def _sink_suffix(d: dict) -> str:
    """Phase 302: show the sink the verifier observed, when it differs.

    `context` is where the payload LANDS (the reflection context);
    `sink_context` is what the verifier saw the payload PRODUCE.  A payload
    that closes an attribute and opens a script block has both, and an
    operator reading only `context` loses the second fact.  Empty when the
    two agree, so ordinary rows do not change.
    """
    sink = (d.get("sink_context") or "").strip()
    ctx = (d.get("context") or "").strip()
    if not sink or sink == ctx:
        return ""
    return (f' <span class="sink" title="sink the verifier observed">'
            f'&#8594; {_esc(sink)}</span>')


def _tool_version() -> str:
    """Package version for the SARIF driver block.  Lazy import: the package
    ``__init__`` imports the scanner, which (transitively) reaches this
    module -- a module-level import here would be circular.  Same pattern
    as ``api.server._version_info``."""
    try:
        from xssentinel import __version__
    except Exception:
        return "0.0.0"
    return __version__


def _finding_dict(f):
    return f.data if hasattr(f, "data") else f


# Human-readable names for the interop exporters (subset of the SARIF name
# table; unknown types fall back to a readable slug).
_INTEROP_TYPE_NAME = {
    "reflected": "Cross-site scripting (reflected)",
    "stored": "Cross-site scripting (stored)",
    "second_order": "Second-order cross-site scripting",
    "dom": "Cross-site scripting (DOM-based)",
    "dom_dynamic": "Cross-site scripting (DOM-based, browser-confirmed)",
    "dom_sink_reachability": "DOM sink reachability (delivery evidence only; "
                              "execution not observed)",
    "stored_dom": "Stored cross-site scripting (DOM-based, browser-confirmed)",
    "blind": "Blind cross-site scripting (out-of-band)",
    "scenario": "Multi-step scenario cross-site scripting",
    "mutation_xss": "Mutation cross-site scripting (mXSS)",
    "dom_clobber": "DOM clobbering cross-site scripting",
    "template_ssti_angularjs": "AngularJS template injection (SSTI)",
    "template_ssti_vue": "Vue template injection (SSTI)",
    "template_ssti": "Server-side template injection (SSTI)",
    "jsonp_xss": "JSONP callback cross-site scripting",
    "jsonpcallback": "JSONP callback cross-site scripting",
    "csp_bypass": "CSP bypass / policy weakness",
    "polyglot_reflection": "Polyglot XSS payload reflection",
    "postmessage_xss": "postMessage cross-site scripting",
    "prototype_pollution": "Prototype-pollution cross-site scripting",
    "service_worker_xss": "Service-worker cross-site scripting",
    "web_worker_xss": "Web-worker cross-site scripting",
    "open_redirect_xss": "Open redirect to cross-site scripting",
    "framework_xss": "Framework DOM cross-site scripting",
    "header_xss": "HTTP header reflection XSS",
    "path_xss": "URL path reflection XSS",
    "cookie_xss": "Cookie reflection cross-site scripting",
    "error_page_xss": "Error-page cross-site scripting",
    "cors_misconfig": "Cross-origin resource sharing (CORS) misconfiguration",
    "xs_leak_surface": "XS-Leaks surface (missing cross-origin isolation)",
    "markdown_xss": "Markdown / BBCode cross-site scripting",
    "time_based_xss": "Time-based XSS (side-channel)",
    "bav": "Adjacent vulnerability confirmed by a BAV probe (SSTI, "
           "open redirect, or CRLF header injection)",
    "upload_xss": "Cross-site scripting via uploaded filename",
    "stored_upload": "Stored cross-site scripting (uploaded file)",
    "source_map_exposed": "Production source map reachable; it carries the "
                          "un-minified front-end sources in sourcesContent",
    "fuzzer_triage": "Fuzzer triage (injectable parameter)",
}


def _interop_type_name(ftype: str) -> str:
    """Resolve a finding type to a display name; framework/template subtypes
    (``framework_react_xss``, ...) collapse to their generic family."""
    if ftype in _INTEROP_TYPE_NAME:
        return _INTEROP_TYPE_NAME[ftype]
    if ftype.startswith("framework_"):
        return _INTEROP_TYPE_NAME["framework_xss"]
    if ftype.startswith("template_ssti_"):
        return _INTEROP_TYPE_NAME["template_ssti"]
    return f"{ftype.replace('_', ' ')} (XSS)"


# Findings whose confirmation travels OUTSIDE the query string encode the
# carrier in the param marker: "(header:User-Agent)", "(cookie:sid)",
# "(path)", "(error_path)".  The nuclei exporter must replay those through
# the right transport (a request header / Cookie / percent-encoded path)
# instead of injecting the marker into a query parameter -- a header XSS
# replayed as "?%28header..." can never match anything.
_NONQUERY_HEADER_RE = re.compile(r"^\(header:([^)]+)\)$", re.I)


_NONQUERY_COOKIE_RE = re.compile(r"^\(cookie:([^)]+)\)$", re.I)


def scan_status(meta: dict) -> str:
    """What the numbers actually say the scan did.

    `findings: []` is one string, but it covers two opposite outcomes: the
    target was tested and held, and the target was never reached at all.  Before
    this existed both produced the same artifact and the same exit code, so a
    dead host, a TLS failure or a WAF black-hole could be delivered as "clean".
    """
    attempted = meta.get("requests_attempted")
    failed = meta.get("requests_failed")
    if attempted is None:
        return "unknown"
    if attempted == 0:
        return "not_tested"
    if failed:
        if failed >= attempted:
            return "unreachable"
        return "partial"
    return "completed"
