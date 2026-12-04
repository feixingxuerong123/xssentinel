"""Burp Suite XML import format."""
from __future__ import annotations

from .common import _NONQUERY_COOKIE_RE, _NONQUERY_HEADER_RE, _esc, _finding_dict, _interop_type_name


# Burp XML: extension/custom issue type.  Burp itself uses per-issue-type
# integers; 134217728 is the type emitted for extension-reported issues and
# every major importer (Dradis, nuclei -burpout consumers, ...) keys on the
# <name> element rather than this number, so a single well-known value is the
# interoperable choice for a tool that is not Burp.
_BURP_TYPE_CUSTOM = 134217728


_BURP_SEVERITY = {"critical": "High", "high": "High", "medium": "Medium",
                  "low": "Low", "info": "Information"}


_BURP_CONFIDENCE = {"certain": "Certain", "high": "Certain", "firm": "Firm",
                    "medium": "Firm", "low": "Tentative", "info": "Tentative"}


def _cdata(s) -> str:
    """Wrap ``s`` in a CDATA section that cannot be broken by its content.

    An XSS payload may itself contain ``]]>`` (a CDATA terminator used by
    some XML-context payloads); embedding it verbatim would corrupt the
    whole Burp import file.  The standard escape splits the terminator.
    """
    return "<![CDATA[" + str(s).replace("]]>", "]]]]><![CDATA[>") + "]]>"


def _raw_request(d: dict) -> str:
    """Best-effort reconstruction of the original HTTP request that produced
    ``d`` (method, target with the confirmed payload injected at ``param``,
    Host header, and a form/query body).  Faithful enough to replay the
    finding in Burp Repeater / a proxy.

    Phase 56: non-query families travel the way they were confirmed --
    ``(header:X)`` payloads are placed on the request header ``X`` and
    ``(cookie:N)`` payloads in a ``Cookie: N=...`` line, instead of being
    injected into the query string where the origin never saw them."""
    from urllib.parse import urlencode, urlparse

    url = d.get("url") or ""
    method = (d.get("method") or "GET").upper()
    param = d.get("param") or ""
    payload = d.get("payload") or ""
    p = urlparse(url)
    host = p.netloc or ""
    path = p.path or "/"
    # Existing query, with the confirmed parameter overwritten -- EXCEPT for
    # non-query carriers (param "(header:X)" etc.), which never touched the
    # query string in the first place.
    qs = dict(x.split("=", 1) for x in p.query.split("&") if "=" in x)
    hdr_m = _NONQUERY_HEADER_RE.match(param)
    ck_m = _NONQUERY_COOKIE_RE.match(param)
    if not (hdr_m or ck_m) and param:
        qs[param] = payload
    lines = [f"{method} {path}?{urlencode(qs)} HTTP/1.1"
             if qs else f"{method} {path} HTTP/1.1",
             f"Host: {host}"]
    if hdr_m:
        lines.append(f"{hdr_m.group(1)}: {payload}")
    elif ck_m:
        lines.append(f"Cookie: {ck_m.group(1)}={payload}")
    if method in ("POST", "PUT", "PATCH"):
        body = urlencode(qs)
        lines += ["Content-Type: application/x-www-form-urlencoded",
                  f"Content-Length: {len(body)}",
                  "", body]
    else:
        lines += ["", ""]
    return "\r\n".join(lines)


def build_burp_xml(findings: list, target: str, meta: dict) -> str:
    """Burp Suite "Export issue data" XML (``<issues>``) for import into Burp
    projects / Dradis / other report frameworks.

    Mirrors the interchange schema consumers expect: every finding becomes an
    ``<issue>`` with serialNumber (stable per url+type+param so re-exports
    dedup), the extension issue type 134217728, a precise name, host/path/
    location split the way Burp does it (path WITHOUT the query string),
    severity/confidence in Burp's vocabulary, a base64-encoded reconstructed
    request, and CWE-79 classification.  The evidence excerpt is embedded as
    the (base64) response so a reviewer sees what echoed.
    """
    from datetime import datetime
    import base64
    import hashlib
    from urllib.parse import urlparse

    export_time = meta.get("generated") or datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S")
    issues = []
    for f in findings:
        d = _finding_dict(f)
        url = d.get("url") or target
        ftype = d.get("type", "reflected")
        param = d.get("param") or ""
        payload = d.get("payload") or ""
        sev = _BURP_SEVERITY.get(d.get("severity", "info"), "Information")
        conf = _BURP_CONFIDENCE.get(
            d.get("confidence", "medium"), "Tentative")
        p = urlparse(url)
        host = f"{p.scheme}://{p.netloc}"
        path = p.path or "/"
        loc = path
        if param:
            loc = f"{path}?{param}="  # entry point marker (no payload)
        ser = int(hashlib.md5(
            f"{url}|{ftype}|{param}".encode("utf-8")).hexdigest()[:15], 16)
        req_raw = _raw_request(d).encode("utf-8")
        req_b64 = base64.b64encode(req_raw).decode("ascii")
        # Burp's evidence pane wants the PROVING TEXT, not a tier label.  The
        # sync scanner keeps that in `proof["snippet"]` (the reflected markup
        # around the payload) and never set `evidence`, so this export used to
        # ship an empty response body for exactly the findings whose reflection
        # we verified.
        _pr = d.get("proof")
        evidence = (d.get("evidence")
                    or (_pr.get("snippet") if isinstance(_pr, dict) else "")
                    or "")
        resp_b64 = ""
        if evidence:
            resp_b64 = base64.b64encode(
                evidence.encode("utf-8")).decode("ascii")
        detail = (d.get("detail") or "").strip()
        if not detail:
            detail = f"{ftype} in {d.get('context', 'unknown')} context"
        transforms = ",".join(d.get("transform") or [])
        if transforms:
            detail += f" (transform ladder: {transforms})"
        # Precompute every CDATA payload so the f-string below contains NO
        # backslash / nested-f-string inside an expression part (Python 3.9
        # forbids both).
        bg = ("Cross-site scripting (XSS) allows an attacker to inject "
              "client-side script into pages viewed by other users. This "
              "finding was confirmed by XSSentinel (payload reflection "
              "verified in an executable context).")
        remed_bg = ("Validate input on arrival and encode all output for the "
                    "context it is written into (HTML entity / attribute / "
                    "JS / CSS as appropriate). See the OWASP XSS Prevention "
                    "Cheat Sheet.")
        detail_body = "\n".join([
            "Type: " + ftype, "Parameter: " + param,
            "Context: " + str(d.get("context", "n/a")),
            "Method: " + str(d.get("method", "GET")),
            "Payload: " + payload, "Evidence: " + evidence,
            "Detail: " + detail])
        remed_detail = ("Re-run the confirmed payload (see PoC below) after "
                        "applying output encoding; the request is reproduced "
                        "by the embedded request message.")
        issues.append(
            f"""  <issue>
    <serialNumber>{ser}</serialNumber>
    <type>{_BURP_TYPE_CUSTOM}</type>
    <name>{_esc(_interop_type_name(ftype))}</name>
    <host>{_esc(host)}</host>
    <path>{_cdata(path)}</path>
    <location>{_cdata(loc)}</location>
    <severity>{sev}</severity>
    <confidence>{conf}</confidence>
    <issueBackground>{_cdata(bg)}</issueBackground>
    <remediationBackground>{_cdata(remed_bg)}</remediationBackground>
    <issueDetail>{_cdata(detail_body)}</issueDetail>
    <remediationDetail>{_cdata(remed_detail)}</remediationDetail>
    <vulnerabilityClassifications>{_cdata("CWE-79")}</vulnerabilityClassifications>
    <references>{_cdata("https://owasp.org/www-community/attacks/xss/")}</references>
    <request base64="true">{req_b64}</request>""" + (
        f'\n    <response base64="true">{resp_b64}</response>' if resp_b64
        else "") + "\n  </issue>")
    body = "\n".join(issues) if issues else ""
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<issues burpVersion="2.1" exportTime="{_esc(export_time)}">\n'
            f'{body}\n'
            f'</issues>\n')
