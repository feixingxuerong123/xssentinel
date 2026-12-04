"""SARIF 2.1.0 for code-scanning dashboards."""
from __future__ import annotations

import json

from ..findings import CATEGORY_HYGIENE, finding_category
from .common import _tool_version


def build_sarif(findings: list, target: str, meta: dict) -> str:
    """SARIF 2.1.0 — industry-standard, CI/issue-tracker integrable (like ZAP,
    Semgrep, CodeQL). Each XSS *type* gets its own rule id so issue trackers
    can triage reflected / stored / DOM / blind separately. Severity maps to a
    result level (high->error, medium->warning, low/info->note)."""
    sev_to_level = {"critical": "error", "high": "error", "medium": "warning",
                    "low": "note", "info": "note"}
    # Phase 22-2: expanded type->rule mapping so every XSS subclass gets a
    # distinct rule id in GitHub Code Scanning / SARIF consumers.  Framework
    # and template types use a prefix wildcard (handled below).
    type_rule = {
        "reflected":            "XSSENTINEL-XSS-REFLECTED",
        "stored":               "XSSENTINEL-XSS-STORED",
        "second_order":         "XSSENTINEL-XSS-SECOND-ORDER",
        "dom":                  "XSSENTINEL-XSS-DOM",
        "dom_dynamic":          "XSSENTINEL-XSS-DOM-DYNAMIC",
        # Phase 265: delivery-only DOM evidence is not a confirmed XSS, so it
        # gets its own rule id -- collapsing it into the DOM-XSS rule would
        # make code-scanning triage read a reachability hint as an error.
        "dom_sink_reachability": "XSSENTINEL-DOM-SINK-REACHABILITY",
        # Phase 207: stored_dom was emitted by scanner_stored.py but missing
        # here, so SARIF consumers collapsed it into the generic
        # XSSENTINEL-XSS rule -- a stored, browser-confirmed finding was
        # indistinguishable from a reflected one in code-scanning triage.
        "stored_dom":           "XSSENTINEL-XSS-STORED-DOM",
        "blind":                "XSSENTINEL-XSS-BLIND",
        "scenario":             "XSSENTINEL-XSS-SCENARIO",
        "mutation_xss":         "XSSENTINEL-XSS-MUTATION",
        "dom_clobber":          "XSSENTINEL-XSS-DOM-CLOBBER",
        "template_ssti_angularjs": "XSSENTINEL-XSS-SSTI-ANGULARJS",
        "template_ssti_vue":    "XSSENTINEL-XSS-SSTI-VUE",
        "template_ssti":        "XSSENTINEL-XSS-SSTI",
        "jsonp_xss":            "XSSENTINEL-XSS-JSONP",
        "jsonpcallback":        "XSSENTINEL-XSS-JSONP",
        "csp_bypass":           "XSSENTINEL-XSS-CSP-BYPASS",
        "polyglot_reflection":  "XSSENTINEL-XSS-POLYGLOT",
        "postmessage_xss":      "XSSENTINEL-XSS-POSTMESSAGE",
        "prototype_pollution":  "XSSENTINEL-XSS-PROTOTYPE",
        "service_worker_xss":   "XSSENTINEL-XSS-SERVICE-WORKER",
        "web_worker_xss":       "XSSENTINEL-XSS-WEB-WORKER",
        "open_redirect_xss":    "XSSENTINEL-XSS-OPEN-REDIRECT",
        "framework_xss":        "XSSENTINEL-XSS-FRAMEWORK",
        "header_xss":           "XSSENTINEL-XSS-HEADER",
        "path_xss":             "XSSENTINEL-XSS-PATH",
        "cookie_xss":           "XSSENTINEL-XSS-COOKIE",
        "error_page_xss":       "XSSENTINEL-XSS-ERROR-PAGE",
        "cors_misconfig":       "XSSENTINEL-CORS-MISCONFIG",
        "xs_leak_surface":      "XSSENTINEL-XSLEAK-SURFACE",
        # Phase 207: both upload types were emitted and had interop names, but
        # no SARIF rule id -- so every upload finding landed on the generic
        # XSSENTINEL-XSS rule in code-scanning consumers.
        "upload_xss":           "XSSENTINEL-XSS-UPLOAD-FILENAME",
        "stored_upload":        "XSSENTINEL-XSS-UPLOAD-STORED",
        "markdown_xss":         "XSSENTINEL-XSS-MARKDOWN",
        "time_based_xss":       "XSSENTINEL-XSS-TIME-BASED",
        "fuzzer_triage":        "XSSENTINEL-XSS-FUZZER-TRIAGE",
        "bav":                  "XSSENTINEL-BAV-ADJACENT",
        "source_map_exposed":   "XSSENTINEL-SOURCE-MAP-EXPOSED",
    }
    # Human-readable rule names keyed by finding type (not rule-id suffix).
    type_name = {
        "reflected":            "Reflected XSS",
        "stored":               "Stored XSS",
        "second_order":         "Second-Order XSS",
        "dom":                  "DOM-based XSS (static heuristic)",
        "dom_dynamic":          "DOM-based XSS (real-browser confirmed)",
        "dom_sink_reachability": "DOM sink reachability (execution not observed)",
        "stored_dom":           "Stored DOM-based XSS (browser-confirmed)",
        "blind":                "Blind XSS (OOB-confirmed)",
        "scenario":             "Scenario XSS (multi-step flow)",
        "mutation_xss":         "Mutation XSS (mXSS)",
        "dom_clobber":          "DOM Clobbering XSS",
        "template_ssti_angularjs": "AngularJS Template SSTI",
        "template_ssti_vue":    "Vue Template SSTI",
        "template_ssti":        "Template SSTI",
        "jsonp_xss":            "JSONP Callback XSS",
        "jsonpcallback":        "JSONP Callback XSS",
        "csp_bypass":           "CSP Bypass Analysis",
        "polyglot_reflection":  "Polyglot XSS Reflection",
        "postmessage_xss":      "postMessage XSS",
        "prototype_pollution":  "Prototype Pollution XSS",
        "service_worker_xss":   "Service Worker XSS",
        "web_worker_xss":       "Web Worker XSS",
        "open_redirect_xss":    "Open Redirect to XSS",
        "framework_xss":        "Framework DOM XSS",
        "header_xss":           "Header Reflection XSS",
        "path_xss":             "Path Reflection XSS",
        "cookie_xss":           "Cookie Reflection XSS",
        "error_page_xss":       "Error Page XSS",
        "cors_misconfig":       "CORS Misconfiguration",
        "xs_leak_surface":      "XS-Leaks Surface (no isolation headers)",
        "upload_xss":           "XSS via Uploaded Filename",
        "stored_upload":        "Stored XSS (Uploaded File)",
        "markdown_xss":         "Markdown/BBCode XSS",
        "time_based_xss":       "Time-Based XSS (side-channel)",
        "fuzzer_triage":        "Fuzzer Triage (injectable param)",
        "bav":                  "BAV Adjacent Vulnerability (SSTI / open-redirect / CRLF)",
        "source_map_exposed":   "Production Source Map Exposed",
    }
    results = []
    seen_rule_types: set[str] = set()  # finding types that appeared
    # Phase 411/421: SARIF feeds code-scanning dashboards, where every result
    # is an alert someone must triage.  A TT configuration note is not an
    # alert; hygiene stays in the human/JSON/CSV report.  One rule, one
    # definition -- findings.finding_category.
    xss_findings = [f for f in findings
                    if finding_category(f) != CATEGORY_HYGIENE]
    for f in xss_findings:
        d = f.data if hasattr(f, "data") else f
        sev = d.get("severity", "info")
        ftype = d.get("type", "reflected")
        # Framework types are dynamic: "framework_react_xss" etc.
        # Map them to the generic framework rule but keep the type name.
        if ftype.startswith("framework_") and ftype not in type_rule:
            rule_id = "XSSENTINEL-XSS-FRAMEWORK"
            display_type = "framework_xss"
        elif ftype.startswith("template_ssti_") and ftype not in type_rule:
            rule_id = "XSSENTINEL-XSS-SSTI"
            display_type = "template_ssti"
        else:
            rule_id = type_rule.get(ftype, "XSSENTINEL-XSS")
            display_type = ftype
        seen_rule_types.add(display_type)
        msg = (f"{ftype} in {d.get('context', 'n/a')} context"
               + (f" via param '{d.get('param')}'" if d.get("param") else "")
               + f" — {d.get('detail', '')}")
        loc = {
            "physicalLocation": {
                "artifactLocation": {"uri": d.get("url", target)},
            }
        }
        if d.get("param"):
            loc["properties"] = {"param": d.get("param"),
                                 "attackPayload": d.get("payload", "")}
        results.append({
            "ruleId": rule_id,
            "level": sev_to_level.get(sev, "note"),
            "message": {"text": msg},
            "locations": [loc],
            "properties": {
                "xssType": ftype,
                "context": d.get("context"),
                "confidence": d.get("confidence"),
                "severity": sev,
                "poc": d.get("poc") or {},
            },
        })
    rules = [{
        "id": type_rule.get(dt, "XSSENTINEL-XSS") if dt in type_rule
              else ("XSSENTINEL-XSS-FRAMEWORK" if dt == "framework_xss"
                    else "XSSENTINEL-XSS-SSTI" if dt == "template_ssti"
                    else "XSSENTINEL-XSS"),
        "name": type_name.get(dt, "CrossSiteScripting"),
        "shortDescription": {"text": type_name.get(dt, "Cross-Site Scripting (XSS)")},
        "fullDescription": {
            "text": "XSSentinel detected a cross-site scripting sink of this "
                    "type. Review the location and payload."
        },
        "helpUri": "https://owasp.org/www-community/attacks/xss/",
        "properties": {"tags": ["security", "xss"]},
    } for dt in seen_rule_types] or [{
        "id": "XSSENTINEL-XSS",
        "name": "CrossSiteScripting",
        "shortDescription": {"text": "Cross-Site Scripting (XSS)"},
        "fullDescription": {"text": "XSSentinel detected a cross-site scripting "
                                    "sink. Review the location and payload."},
        "helpUri": "https://owasp.org/www-community/attacks/xss/",
        "properties": {"tags": ["security", "xss"]},
    }]
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "XSSentinel",
                    "informationUri": "https://xssentinel.local",
                    # Package version, not a hand-copied literal -- the SARIF
                    # consumer keys tool.version for regression triage, and a
                    # stale constant there quietly mislabels every export.
                    "version": _tool_version(),
                    "rules": rules,
                }
            },
            "originalUriBaseIds": {},
            "results": results,
            "properties": {
                "target": target,
                "requests": meta.get("requests"),
                "waf": meta.get("waf"),
            },
        }],
    }
    return json.dumps(doc, ensure_ascii=False, indent=2)
