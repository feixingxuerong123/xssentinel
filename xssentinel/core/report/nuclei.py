"""Nuclei YAML templates and the template directory writer."""
from __future__ import annotations

import json
import re

from ..fsutil import secure_write_text
from .common import _NONQUERY_COOKIE_RE, _NONQUERY_HEADER_RE, _finding_dict, _interop_type_name


# Marker tokens (xssm_1a2b, xssp_, xssup_, q_-style overrides, ...) are
# random per probe, but a finding stores the EXACT payload that produced its
# echo, and a nuclei template replays that payload -- request and matcher
# therefore share the same token and stay self-consistent.  Skeleton
# normalisation is only a fallback for oversized payloads (where a word the
# server may trim is matched on its stable markup core).
_MARKER_TOKEN_RE = re.compile(r"(?:xss[a-z]*_|xserr_|xssup_)[0-9a-f]{2,}", re.I)


def _matcher_skeleton(payload: str) -> str:
    """A stable substring of ``payload`` that survives marker-token churn."""
    if not payload:
        return "xssentinel"
    stable = _MARKER_TOKEN_RE.sub("XSSENTINEL", payload)
    return stable if len(stable) <= 80 else stable[:80]


def _nuclei_slug(s: str) -> str:
    """nuclei-safe id fragment (lowercase [a-z0-9-])."""
    s = re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")
    return s or "xss"


def _nuclei_severity(sev: str) -> str:
    return sev if sev in ("critical", "high", "medium", "low", "info") \
        else "info"


def _request_target(d: dict) -> tuple[str, dict]:
    """Return (path, query-dict) with the confirmed payload placed at param.
    Used to rebuild a runnable nuclei request from a finding."""
    from urllib.parse import urlparse

    p = urlparse(d.get("url") or "")
    qs = {}
    if p.query:
        for pair in p.query.split("&"):
            if "=" in pair:
                k, _, v = pair.partition("=")
                qs.setdefault(k, v)  # keep first like the original send
    param = d.get("param") or ""
    if param:
        qs[param] = d.get("payload") or ""
    return (p.path or "/", qs)


def _nuclei_template(f: dict, target: str) -> dict:
    """Build ONE nuclei YAML template string for a finding.  Returns
    {"id": ..., "yaml": ...}."""
    import hashlib
    from urllib.parse import urlencode

    d = _finding_dict(f)
    ftype = d.get("type", "reflected")
    param = d.get("param") or ""
    # Phase 213: fragment-carried keys (``q@hash`` from the DOM engine) never
    # ride an HTTP request -- a template asking for ``?q@hash=`` would replay
    # against a server that cannot read the fragment.  Keyless, exactly like
    # the pre-Phase-213 dom templates.
    if param.endswith("@hash"):
        param = ""
    payload = d.get("payload") or ""
    method = (d.get("method") or "GET").upper()
    url = d.get("url") or target
    path, qs = _request_target(d)
    sev = _nuclei_severity(d.get("severity", "info"))
    tname = _interop_type_name(ftype)
    skeleton = _matcher_skeleton(payload)
    stem = hashlib.md5(f"{url}|{param}|{ftype}".encode("utf-8")).hexdigest()[:10]
    tid = f"xssentinel-{_nuclei_slug(ftype)}-{stem}"
    detail = (d.get("detail") or f"{tname} confirmed by XSSentinel").strip()
    # Findings whose confirmation lives OUTSIDE the response body cannot be
    # re-verified by a plain HTTP body matcher -- blind (OOB beacon) and
    # cors_misconfig (response-header grant) findings are emitted as
    # documentation templates (no false-positive risk when run).
    is_upload = ftype in ("upload_xss", "stored_upload")
    is_ob = ftype in ("blind",)
    # Phase 85: placeholder payloads ("(SRI: ...)", "(postMessage listener)",
    # ...) are not runnable HTTP attacks -- export as documentation
    # templates instead of polluting the nuclei directory with
    # never-matching bodies (same guard verify_fix applies).
    if payload.startswith("(") and payload.endswith(")"):
        is_ob = True
    is_doc = is_ob or ftype in ("cors_misconfig", "xs_leak_surface",
                                "source_map_exposed")
    doc_tag = ("oob" if is_ob
               else "cors" if ftype == "cors_misconfig"
               else "xsleak" if ftype == "xs_leak_surface"
               else "sourcemap" if ftype == "source_map_exposed" else "")

    header = [
        f"id: {tid}",
        "info:",
        f"  name: {_yaml_dq(tname)}",
        "  author: XSSentinel",
        f"  severity: {sev}",
        f"  description: {_yaml_dq(detail)}",
        "  reference:",
        "    - https://owasp.org/www-community/attacks/xss/",
        "  tags: xss,xssentinel" + (f",{doc_tag}" if doc_tag else ""),
    ]
    if is_doc:
        return {"id": tid, "yaml": "\n".join(header) + "\n"}

    # --- request block -----------------------------------------------------
    lines: list[str] = []
    if is_upload:
        field = param.split("[")[0] if "[" in param else param
        # Reproduce the multipart the live probe sent (requests ``files=``):
        # the Content-Type boundary is the bare token and every body
        # delimiter is ``--<token>``.  (A previous draft wrote
        # ``------<dashed-token>`` -- 10 dashes -- which no server parser
        # recognises, so the replayed upload silently did nothing.)
        boundary = "xssentinelb"
        dash = "--" + boundary
        body = (f"{dash}\r\n"
                f'Content-Disposition: form-data; name="{field}"; '
                f'filename="{payload}"\r\n'
                "Content-Type: text/plain\r\n\r\n"
                "xssentinel upload probe\r\n"
                f"{dash}--")
        # The closing delimiter ends the body; Content-Length counts exactly
        # the bytes after the header blank line (no trailing CRLF, so the
        # block scalar round-trips byte-for-byte).
        raw_text = (f"POST {path} HTTP/1.1\r\n"
                    "Host: {{Hostname}}\r\n"
                    f"Content-Type: multipart/form-data; boundary={boundary}\r\n"
                    f"Content-Length: {len(body.encode('utf-8'))}\r\n"
                    "\r\n" + body)
        lines += ["http:",
                  "  - raw:",
                  "      - |"]
        for ln in raw_text.split("\r\n"):
            # Empty raw lines stay empty inside the literal block (padding
            # them with spaces would corrupt the HTTP blank-line delimiter).
            lines.append(f"        {ln}" if ln else "")
    _hdr = _NONQUERY_HEADER_RE.match(param or "")
    _ck = _NONQUERY_COOKIE_RE.match(param or "")
    if _hdr or _ck:
        # Header / cookie replay: the payload must travel in a request
        # header (or Cookie), NOT a query parameter.
        from urllib.parse import quote, urlparse as _u
        m = _hdr or _ck
        carrier_name = m.group(1)
        p0 = _u(url)
        target0 = p0.path or "/"
        if p0.query:
            target0 += "?" + p0.query
        if _hdr:
            carrier_line = f"{carrier_name}: {payload}"
        else:
            carrier_line = f"Cookie: {carrier_name}={payload}"
        raw_text = (f"{method} {target0} HTTP/1.1\r\n"
                    "Host: {{Hostname}}\r\n"
                    f"{carrier_line}\r\n"
                    "\r\n")
        lines += ["http:",
                  "  - raw:",
                  "      - |"]
        for ln in raw_text.split("\r\n"):
            lines.append(f"        {ln}" if ln else "")
    elif (param or "").startswith("(") or \
            ftype in ("path_xss", "error_page_xss"):
        # Path / error-page replay: the payload rides in the URL PATH (the
        # finding URL already carries it).  Percent-encode the path exactly
        # like the wire did; the server decodes it back and echoes the
        # payload, which the matcher word then confirms.
        from urllib.parse import quote, urlparse as _u
        p0 = _u(url)
        enc_path = quote(p0.path or "/", safe="/:@-._~!$&'()*+,;=%")
        target0 = enc_path + (f"?{p0.query}" if p0.query else "")
        raw_text = (f"{method} {target0} HTTP/1.1\r\n"
                    "Host: {{Hostname}}\r\n"
                    "\r\n")
        lines += ["http:",
                  "  - raw:",
                  "      - |"]
        for ln in raw_text.split("\r\n"):
            lines.append(f"        {ln}" if ln else "")
    elif method == "POST":
        # Form body: CSRF/hidden fields ride along when recorded.
        body_pairs = dict(d.get("csrf_fields") or {})
        body_pairs[param] = payload
        body_qs = urlencode(body_pairs)
        lines += ["http:",
                  "  - method: POST",
                  f"    path:\n      - \"{{{{BaseURL}}}}{path}\"",
                  "    headers:",
                  "      Content-Type: application/x-www-form-urlencoded",
                  f"    body: {_yaml_dq(body_qs)}"]
    else:
        url_with_q = urlencode(qs)
        target_line = f"{path}?{url_with_q}" if url_with_q else path
        lines += ["http:",
                  "  - method: GET",
                  f"    path:\n      - \"{{{{BaseURL}}}}{target_line}\""]
    # --- matcher -----------------------------------------------------------
    # The template replays the EXACT stored payload, so the matcher word is
    # that payload verbatim: the echo of a still-vulnerable target contains
    # the same marker token the request carries (normalising the token away,
    # as an early draft did, makes the word never match the actual echo).
    # Only oversized payloads fall back to a token-stable skeleton.
    word = payload if len(payload) <= 200 else skeleton
    lines += ["    matchers-condition: and",
              "    matchers:",
              "      - type: word",
              "        part: body",
              "        words:",
              f"          - {_yaml_dq(word)}"]
    return {"id": tid, "yaml": "\n".join(header) + "\n"
            + "\n".join(lines) + "\n"}


def _yaml_dq(s: str) -> str:
    """Render ``s`` as a safe double-quoted YAML scalar (JSON-style
    escaping is valid YAML)."""
    return json.dumps(s, ensure_ascii=False)


def build_nuclei_yaml(findings: list, target: str, meta: dict) -> str:
    """Render every finding as nuclei YAML templates (``---`` separated).
    Useful for the API / embedding; the CLI path writes one file per template
    into a directory via :func:`write_nuclei_dir`."""
    parts = []
    for f in findings:
        t = _nuclei_template(f, target)
        parts.append(t["yaml"])
    return "\n---\n".join(parts)


def write_nuclei_dir(findings: list, target: str, meta: dict,
                     out_dir: str) -> list[str]:
    """Write one nuclei template per finding into ``out_dir`` (created if
    missing).  Returns the written file paths.  Empty findings => empty dir."""
    import os

    os.makedirs(out_dir, exist_ok=True)
    seen: dict[str, int] = {}
    written = []
    for f in findings:
        t = _nuclei_template(f, target)
        tid = t["id"]
        n = seen.get(tid, 0)
        seen[tid] = n + 1
        fname = f"{tid}-{n + 1}.yaml" if n else f"{tid}.yaml"
        path = os.path.join(out_dir, fname)
        secure_write_text(path, t["yaml"])
        written.append(path)
    return written
