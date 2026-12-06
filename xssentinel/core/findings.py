"""Shared finding dataclass + the default transform ladder.

Extracted from scanner.py (Phase 40) so scanner mixins can import them
without a circular import (scanner imports the mixins; mixins import
this module).
"""
from __future__ import annotations

# Evidence tiers a finding may state in its `evidence_class` key.  The four
# browser-* ones come from `scanner._grade_evidence()` reading the headless
# replay outcome; this one cannot, because its proof is a real victim browser
# fetching an out-of-band URL -- a channel the dialog hook never sees (CSP that
# blocks alert() does not block a resource load).  Lives here so the mixins can
# name it without importing scanner (circular).
EVIDENCE_OOB = "oob-confirmed"

# The strongest claim a `verify_semantic` / pure-Python-model finding can make:
# the HTML model says the payload landed in an executable context, and NO
# browser was ever pointed at it.  This is not `browser-unavailable` ("nothing
# looked"), and it is not `browser-executed` -- calling a model verdict either of
# those misstates the evidence in one of two directions, and both directions
# have already happened once in this codebase.
EVIDENCE_MODEL = "model-only"

# Nothing looked at all: no browser, no replay, no model verdict.  Header audits
# (CSP / CORS / XS-Leaks) and pure reflection checks land here.  Sites use this
# CONSTANT rather than the helper because the helper also appends
# "execution unverified" to the detail -- prose that means nothing for a finding
# that never claimed execution, and that a client would read as hedging.
EVIDENCE_NO_BROWSER = "browser-unavailable"

# The top class: a real browser replayed the page and a dialog carried the
# probe token.  A constant so emit sites that KNOW they were browser-confirmed
# can state it without hand-typing the string the helper would return.
EVIDENCE_BROWSER_EXECUTED = "browser-executed"

# Phase 265: source->sink reachability without observed execution is a
# DIFFERENT finding class, not a high XSS whose confidence was lowered.
# Keeping it as `dom_dynamic/high` made the canonical safe pattern
# (sanitize()->innerHTML) a false positive on the range6 safe twin; the
# honest object is a low-severity reachability hint that the report can
# still show.  See dom_dynamic_finding().
DOM_DELIVERY_TYPE = "dom_sink_reachability"

# Phase 423: the Electron client audit's second tier.  `static-config`
# (Phase 422) says "this renderer can escalate"; this one says "AND this
# application registers an entry point that feeds it".  It is deliberately
# NOT `browser-executed`: the deep-link handler is injected at runtime
# (`setHandler`), so no static reader can follow the bytes from the entry
# to the sink, and claiming execution would be a guess dressed as a
# verdict.
#
# Same shape as DOM_DELIVERY_TYPE above, and the same reasoning: a
# reachability hint is its own class, not a high finding with the
# confidence turned down.
EVIDENCE_ENTRYPOINT_CORRELATED = "entrypoint-correlated"

# Phase 422: the Electron audit's first tier -- a dangerous webPreferences
# flag was found, with nothing said about whether untrusted bytes can get
# there.  Distinct from `browser-unavailable`, which means "no browser
# looked at a web page"; here there is no page at all, the input is a
# local application package.
EVIDENCE_STATIC_CONFIG = "static-config"

# What a captured secret is replaced with in a finding, a PoC and a stored job.
REDACTED = "<redacted-credential>"

# Phase 421: the ONE place that reads a finding's channel.
#
# Three surfaces count findings -- the JSON/HTML report, the MCP scan tool and
# the REST job store -- and before this function each carried its own copy of
# `payload.get("category") == "hygiene"` (the MCP one inline, the two report
# modules as identically-named local `_cat` helpers).  A rule hand-written per
# surface is the bug family this project has paid for four times: the copies
# drift, and the drift stays invisible until two artifacts disagree about the
# same scan.
CATEGORY_XSS = "xss"
CATEGORY_HYGIENE = "hygiene"


def finding_category(f) -> str:
    """Return the channel of a finding: ``"xss"`` or ``"hygiene"``.

    Accepts a :class:`Finding`, anything exposing ``.data`` / ``.to_dict()``,
    or a plain dict (persisted rows and MCP payloads are dicts).  A missing or
    empty category reads as ``"xss"``: Phase 411 requires pre-411 artifacts to
    score exactly as they did, and only the two TT note types are ever mapped
    to hygiene -- by the layer that emits them, not by a reader guessing.
    """
    if isinstance(f, dict):
        payload = f
    elif hasattr(f, "data"):
        payload = f.data
    elif hasattr(f, "to_dict"):
        payload = f.to_dict()
    else:
        payload = f
    if not isinstance(payload, dict):
        return CATEGORY_XSS
    return payload.get("category") or CATEGORY_XSS


def split_finding_counts(findings) -> tuple[int, int]:
    """Return ``(xss_count, hygiene_count)`` for a finding sequence."""
    total = len(findings)
    hygiene = sum(1 for f in findings
                  if finding_category(f) == CATEGORY_HYGIENE)
    return total - hygiene, hygiene


_CRED_EXACT = {"pass", "passwd", "pwd", "pin", "otp", "ssn", "cvv",
               "password", "secret", "auth", "authorization", "cookie"}
_CRED_SUBSTR = ("password", "passwd", "secret", "private_key", "client_secret",
                "authorization", "card_number", "cc_number", "security_code",
                "cvv2", "bearer")


def _grade_evidence(headless, confidence: str, detail: str,
                    model_judged: bool = False):
    """Turn "what the browser did" into a stated tier plus a confidence.

    Two questions were collapsed into one label here: how bad the issue is if it
    is real (severity) and how sure we are that it is real (confidence).  Both
    were hard-coded to high/high at the finding site, so a finding that the real
    Chromium REFUTED -- it loaded the page, no dialog carried the probe token --
    reached the client with the same confidence as one whose dialog did.

    Severity is deliberately NOT touched by this function, and that is not
    caution: `benchmark/runner.py` reads severity as "was this detected", so
    expressing doubt through severity would convert true positives into silent
    false negatives -- trading one honesty problem for a worse one.  Doubt
    belongs in `confidence` and in the named `evidence_class`, both of which the
    report prints.

    `outcome` is what makes the difference expressible at all: `confirmed: False`
    alone conflates "replayed and did not fire" with "never replayed", and only
    the first of those is evidence against the finding.

    Lives in this module (not scanner.py) because the scanner mixins emit
    findings too and cannot import scanner -- this module is the cycle-free
    layer they all share.

    `model_judged=True` is for callers whose whole proof is `verify_semantic` /
    the pure-Python HTML model.  They must not land on the plain
    "execution unverified" clause, which would erase the one judgement that WAS
    made; say "no browser replayed it" instead.  An explicit parameter, never
    inferred from the shape of `headless` -- guessing there would re-create the
    exact mislabeling this function exists to prevent.
    """
    h = headless or {}
    outcome = h.get("outcome")
    if not outcome:                      # an older/other verifier dict
        if h.get("confirmed"):
            outcome = "fired"
        elif not h.get("available"):
            outcome = "unavailable"
        elif "error" in (h.get("detail") or "").lower():
            outcome = "errored"
        else:
            outcome = "not-fired"
    if outcome == "fired":
        return (EVIDENCE_BROWSER_EXECUTED, "high", detail)
    if outcome == "not-fired":
        return ("browser-refuted", "low",
                detail + " | browser replay did NOT reproduce execution: report"
                         " as unconfirmed, and note this is not proof of absence")
    if outcome == "errored":
        return ("browser-error", confidence,
                detail + " | browser replay errored, so the strongest evidence"
                         " class is MISSING from this finding")
    if model_judged:
        return (EVIDENCE_MODEL, confidence,
                detail + " | no real-browser replay: the pure-Python HTML model"
                         " judged this an executable context, which is weaker"
                         " than observed execution")
    return (EVIDENCE_NO_BROWSER, confidence,
            detail + " | no browser replay available; execution unverified")


def dom_dynamic_evidence(d: dict) -> dict:
    """Phase 260: the DOM-dynamic emit contract, in ONE place.

    ``d`` is one row of ``DynamicDomAnalyzer.analyze``'s output.  Since
    Phase 226 that row carries ``executed`` -- the engine's own statement of
    what the browser did: True means the page's handler fired the marker at
    the instrumented sink; False means the attacker-controlled source
    REACHED the sink but no execution was observed in that browser
    ("delivery evidence only -- not proof of absence").

    Both wrappers must state exactly that, and Phase 260 measured what two
    hand-kept copies cost.  On the parity gate's DOM slice the two engines
    handed back byte-identical rows (``confidence=medium``,
    ``executed=False`` on all three flagged endpoints) and still emitted
    different findings:

      * sync hard-coded ``outcome="fired"``, which ``_grade_evidence`` turns
        into browser-executed/high -- so it MASKED the engine's
        ``executed=False`` and claimed an execution that was never observed;
      * async passed the engine's raw row confidence through, so the same
        row read as ``medium``.

    Same input, two claims, gate red.  Hence: one function, called by
    ``scanner_layers._scan_dom`` (sync) and
    ``async_scanner_layers._scan_dom_async`` (async).

    Severity is NOT part of the returned contract, on ``_grade_evidence``'s
    own terms: severity is what ``benchmark/runner.py`` reads as "was this
    detected", so expressing doubt through it would convert true positives
    into silent false negatives.  Doubt lives in ``confidence`` and in the
    named ``evidence_class``; callers keep their ``severity="high"``.

    ``executed`` absent (a pre-Phase-226 row, or a hand-built one): fall back
    to the row's own ``confidence``, because that is what the flag was split
    out of -- "high" there MEANT the sink fired.  Reading absence as "not
    executed" instead would silently demote every legacy row to
    browser-refuted, which is a claim nobody made.
    """
    executed = d.get("executed")
    if executed is None:
        executed = d.get("confidence") == "high"
    if executed:
        h = {"available": True, "confirmed": True, "outcome": "fired",
             "detail": "marker executed in real browser sink"}
    else:
        h = {"available": True, "confirmed": False, "outcome": "not-fired",
             "detail": "marker delivered to the sink; execution unobserved"}
    cls, conf, detail = _grade_evidence(h, d.get("confidence", "high"),
                                        d.get("detail", ""))
    return {"headless": h, "evidence_class": cls,
            "confidence": conf, "detail": detail}


def dom_dynamic_finding(d: dict) -> dict:
    """Phase 265: choose the FINDING CLASS for one engine row.

    This is the only place that decides type/severity/proof, so the two
    engines cannot drift back to hand-kept emit contracts.  The distinction
    is measured, not stylistic:

      * ``executed=True`` -> ``dom_dynamic`` / high, with the sink snippet as
        proof.  A real browser's page code fired the carrier.
      * ``executed=False`` -> ``dom_sink_reachability`` / low, with **no**
        proof.  The source reached the sink but no execution was observed.
        Emitting it as high ``dom_dynamic`` made the canonical safe pattern
        (``DOMPurify.sanitize()->innerHTML``) a false positive; emitting no
        proof keeps the Phase 218 cap meaningful and stops a bare probe
        marker from masquerading as execution evidence.

    The low class is still exported (report/SARIF/UI), not dropped: it is a
    lead a human can verify, and "not observed" is not "impossible".
    """
    ev = dom_dynamic_evidence(d)
    if ev["evidence_class"] == EVIDENCE_BROWSER_EXECUTED:
        return {"type": "dom_dynamic", "severity": "high",
                "proof": d.get("snippet") or None, **ev}
    return {"type": DOM_DELIVERY_TYPE, "severity": "low",
            "proof": None, **ev}


def extract_replay_token(payload: str) -> str | None:
    """The unique marker a fired dialog must carry for confirmation.

    ``verifier.mark`` rewrites the payload's alert() argument to the
    marker, so when the payload executes, the dialog message IS that
    argument -- extract it from the (possibly transformed) payload
    instead of threading a token through every yield site.  Order
    mirrors mark()'s stamp shapes: plain alert('..'), the paren-free
    alert`..`, the concat stamp window['ale'+'rt']('..'), and (Phase 356)
    the UNQUOTED form ``alert(<10-digit numeric_alias>)`` whose dialog text
    is the alias itself.  No match means the replay cannot be ATTRIBUTED
    to this probe -- return None so the caller skips verification rather
    than risk a false browser-refuted grade on an unattributable dialog.

    Phase 217: shared by BOTH engines' headless-confirmation paths (the
    async wrapper's ``_probe_token`` delegates here) -- two copies of a
    carrier contract is the Phase 207 drift shape.
    Phase 357: the async engine started sending the payload's own argument
    style, so the primary form on a bare ``<script>alert(1)</script>`` is
    now numeric.  Without the numeric shape here, headless verification was
    silently skipped and range3's browser-evidence gate lost its only
    ``fired`` row (CI run 41799682389).  Ten digits only: ``alert(999)`` is
    an operator's literal, not a marker.
    """
    import re as _re
    m = (_re.search(r"alert\(\s*['\"]([^'\"]{2,})['\"]\s*\)", payload)
         or _re.search(r"alert`\s*([^`]{2,})\s*`", payload)
         or _re.search(r"rt\]\(\s*['\"]([^'\"]{2,})['\"]\s*\)", payload)
         or _re.search(r"(?:alert|confirm|prompt)\(\s*(\d{10})\s*\)",
                       payload))
    if m:
        return m.group(1)
    # Fallback: a marker-token run anywhere in the payload (hex-suffixed
    # stems like xssp_q_2813 / xssentinel_async_q_2813 / xssup_field_...).
    m = _re.search(r"[A-Za-z_]*xss[A-Za-z0-9_]*?[0-9a-f]{4,}", payload)
    return m.group(0) if m else None


def cap_unverified_severity(data: dict) -> bool:
    """Phase 218 (1.5-②): a HIGH/CRITICAL claim with neither browser
    evidence nor a verifiable proof is capped to MEDIUM.

    The rule the 210b record asked for, in its measured shape.  "Browser
    evidence" = evidence_class browser-executed, an OOB callback (a real
    victim browser executed the payload), or a confirmed headless replay.
    "Verifiable proof" = a non-empty ``proof`` payload the report can show
    (sync ``_record`` attaches one to every reflected confirmation, so the
    standard reflection path is unaffected).  What remains on the high
    shelf after the cap is exactly the population that can back its claim
    -- measured on the lab and the matrix, the residues are the static
    analysis hints (trusted_types taint_flow / policy_bypass family),
    symmetric between the engines since Phase 217.

    Severity only: the detection's own confidence is untouched, and the
    scoring denominator (high/medium/critical counts as detected) does not
    move -- a capped finding is still a finding, just not one allowed to
    shout.  Idempotent; returns True when the cap fired.
    """
    if data.get("severity") not in ("high", "critical"):
        return False
    if data.get("evidence_class") in (EVIDENCE_BROWSER_EXECUTED, EVIDENCE_OOB):
        return False
    if (data.get("headless") or {}).get("confirmed"):
        return False
    # A verifiable basis: a proof payload the report can show, OR a judged
    # reflection's own response excerpt (``evidence``).  The second half is
    # what keeps the engines symmetric: sync attaches ``proof`` to every
    # reflected confirmation (``_record``), async encodes the same excerpt
    # in ``evidence`` with NO proof field -- a proof-only check would cap
    # async's entire reflected family while sync's stayed high (measured
    # before the first matrix run of this phase: 69 vs 63 highs would have
    # split by engine).  The static hints this rule targets carry NEITHER
    # (measured on trusted_types_taint_flow: no proof, no evidence key).
    if data.get("proof") or data.get("evidence"):
        return False
    data["severity"] = "medium"
    data["detail"] = (data.get("detail") or "") + (
        " | severity capped to medium: high claim with neither browser "
        "evidence nor a verifiable proof (evidence-shape rule)")
    return True


_DEFAULT_TRANSFORMS = [
    [],  # base
    ["mixed_case"],
    ["html_entity_named"],
    ["url_encode_selective"],
    ["comment_break"],
    ["null_byte"],
    ["mixed_case", "comment_break"],
    ["fullwidth"],
    ["constructor_escape"],
    ["interleave_nulls"],
    ["utf7"],
    ["js_unicode"],
    ["css_unicode"],
    ["html5_entities"],
    ["duplicate_attribute"],
]



class Finding:
    def __init__(self, **kw):
        # Phase 411: every finding belongs to one of two channels.  "xss" is
        # an XSS claim (what the scanner is for); "hygiene" is a page-level
        # configuration observation that is not evidence of an XSS -- the
        # Trusted Types `no_policy` / `policy_unused` notes are the first
        # members.  Defaulting here (not at each of the ~40 construction
        # sites) is what makes the default exhaustive: a new finding cannot
        # silently join the wrong channel.
        kw.setdefault("category", "xss")
        self.data = kw

    def to_dict(self):
        return self.data


def _norm(url: str) -> str:
    """Normalize a URL for comparison/dedup: drop fragment, default port, and
    lowercase scheme+host.  Query string is kept (so /p?a=1 vs /p?b=2 differ)
    but NOT sorted (param order rarely matters for dedup grouping)."""
    from urllib.parse import urlparse, urlunparse
    p = urlparse(url)
    scheme = p.scheme.lower()
    netloc = p.netloc.lower()
    # strip default ports so http://h:80/p == http://h/p
    if scheme == "http" and netloc.endswith(":80"):
        netloc = netloc[:-3]
    elif scheme == "https" and netloc.endswith(":443"):
        netloc = netloc[:-4]
    path = p.path or "/"
    return urlunparse((scheme, netloc, path, p.params, p.query, ""))


def _proof(resp, method, param, payload):
    return {
        "status": resp.status_code,
        "method": method,
        "param": param,
        "payload": payload,
        "snippet": _safe_snippet(resp.text, payload),
    }


def _safe_snippet(text, payload, width=120):
    i = text.find(payload[:30] if payload else "")
    if i == -1:
        return ""
    return text[max(0, i - 40): i + width].replace("\n", " ")


def _is_credential_field(name: str) -> bool:
    """True when a form-field or header NAME says its value is a secret.

    Short/ambiguous names match exactly -- a substring rule would redact
    `compass`, `typing` and `mapping` and quietly break the replays those fields
    are needed for.  Long names are distinctive enough to match anywhere.

    CSRF/nonce fields are deliberately NOT here: they are what makes a replay
    pass, and a one-time token is not the kind of secret that must never appear
    in a report.
    """
    n = (name or "").strip().lower()
    return n in _CRED_EXACT or any(h in n for h in _CRED_SUBSTR)


def attach_replay_ctx(finding, tl) -> None:
    """Phase 48: attach the OTHER (non-target) form fields of the request
    that produced ``finding`` -- typically CSRF/hidden tokens -- so PoC
    generators can emit a replay that passes CSRF checks.

    ``tl`` is the scanner's per-thread context holder (threading.local)
    whose ``reqctx`` was set by _scan_param for the endpoint currently
    being probed.  Guards: only POST-ish findings whose url+method match
    the live context, and only when the endpoint actually had extra body
    fields besides the injected parameter.

    Fields whose name says it holds a credential are masked, not dropped: this
    dict is copied verbatim into the curl and HTML PoC, so scanning a login form
    used to write the captured password into a client deliverable that is
    forwarded, archived and re-read for months.  The NAME stays so the operator
    can see the field exists and supply a value.
    """
    d = finding.data if hasattr(finding, "data") else finding
    if d.get("method") in (None, "GET") or "csrf_fields" in d:
        return
    rc = getattr(tl, "reqctx", None) if tl is not None else None
    if not (rc and rc.get("url") == d.get("url")
            and rc.get("method") == d.get("method")):
        return
    param = d.get("param")
    extra = {k: (REDACTED if _is_credential_field(k) else v)
             for k, v in (rc.get("data") or {}).items()
             if v is not None and k != param}
    if extra:
        d["csrf_fields"] = extra

