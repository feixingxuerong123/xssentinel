"""Pure predicates and URL/param helpers for the DOM engine.

Split out of ``dom_engine.py`` (Phase 417).  No Playwright object is
touched here: every function takes text or a URL and returns a value, so
the gates that call them (and the tests that patch ``dom_engine.X``)
keep working through the engine module's namespace.
"""
from __future__ import annotations

import re

from .dom_assets import (
    _ASYNC_PAGE_RE,
    _CAN_EXEC_RE,
    _CLIENT_JS_RE,
    _DOM_SETTLE_ASYNC_MS,
    _DOM_SETTLE_MS,
    _DOM_SETTLE_QUICK_MS,
    _EXT_SCRIPT_RE,
    _HTML_EXEC_RE,
    _INLINE_SCRIPT_RE,
)


def page_has_client_js(html: str) -> bool:
    """Quick pre-filter: only spend a browser session on pages that actually
    run client-side JS (skip plain HTML to save time)."""
    return bool(_CLIENT_JS_RE.search(html or ""))


def page_has_external_script(html: str) -> bool:
    return bool(_EXT_SCRIPT_RE.search(html or ""))


def page_source_hints(html: str) -> dict:
    """Which attacker-controlled DOM sources does this page actually read?

    Phase 352 budget gate.  The probe set is the browser cost multiplier
    (each goto probe pays navigation + settle); a page that never mentions
    ``document.cookie`` cannot be reached through a cookie.  This is a
    *source* gate, not a sink gate: an unknown construct still receives the
    conservative location fallback, and an external bundle always keeps
    hash+search because its router source read is invisible in the HTML.
    """
    low = (html or "").lower()
    ext = bool(_EXT_SCRIPT_RE.search(html or ""))
    has_hash = any(t in low for t in ("location.hash", "hashchange",
                                      "location['hash']", 'location["hash"]',
                                      ".fragment"))
    has_search = any(t in low for t in ("location.search", "urlsearchparams",
                                        "location.query", ".searchparams"))
    has_href = any(t in low for t in ("location.href", "document.url",
                                      "document.documenturi"))
    has_path = "location.pathname" in low
    has_ref = "document.referrer" in low
    has_cookie = "document.cookie" in low
    has_name = any(t in low for t in ("window.name", "window['name']",
                                      'window["name"]'))
    has_pm = (("addeventlistener" in low and "message" in low)
              or "onmessage" in low or ".postmessage(" in low)
    mentions_location = "location" in low
    # A generic `location` read with no property name is the conservative
    # fallback: a dynamically built accessor (location["ha"+"sh"]) must not
    # lose its probes.  When NO location mention exists at all, only the
    # explicitly read sources (cookie/referrer/name/message) remain.
    if mentions_location and not (has_hash or has_search or has_href or has_path):
        has_hash = has_search = True
    return {"hash": has_hash, "search": has_search, "href": has_href,
            "path": has_path, "referrer": has_ref, "cookie": has_cookie,
            "window_name": has_name, "postmessage": has_pm, "external": ext}


def page_can_run_sink(html: str) -> bool:
    """Pre-filter: can this page execute code that could reach a sink?

    Used together with :func:`page_has_client_js` -- passing both means the
    page is worth a real-browser pass.  Phase 159: this answers "is the page
    provably inert?", NOT "did we recognise a sink?".  True for anything we
    cannot see inside (external scripts, unparseable script bodies, DOM
    globals), so the filter can only ever SKIP a browser session that cannot
    possibly produce a DOM finding.
    """
    if not html:
        return False
    if _EXT_SCRIPT_RE.search(html):
        return True
    if _HTML_EXEC_RE.search(html):
        return True
    for body in _INLINE_SCRIPT_RE.findall(html):
        if _CAN_EXEC_RE.search(body or ""):
            return True
    return False


def dom_settle_ms(html: str) -> int:
    """Adaptive post-navigation settle, by the page's own load evidence."""
    if not html:
        return _DOM_SETTLE_MS
    if _EXT_SCRIPT_RE.search(html):
        return _DOM_SETTLE_MS          # network + parse of a bundle
    if _ASYNC_PAGE_RE.search(html):
        return _DOM_SETTLE_ASYNC_MS    # inline timer/fetch
    return _DOM_SETTLE_QUICK_MS        # synchronous render


def carrier_shapes(html: str) -> tuple:
    """Carrier subset for the exploratory wave, chosen from page features.

    A safe page used to replay all six carriers, each with a navigation +
    settle, to prove nothing fires.  The page's own code decides which shapes
    can execute: html/svg cover element injection, ``js`` needs a
    string-eval sink, ``url`` needs a navigation sink, ``mxss`` needs a
    sanitizer, ``data-module`` needs dynamic import.  Hit-driven waves still
    use the full set -- there the channel already delivered.
    """
    shapes = [s for s in _CARRIER_SHAPES if s[0] in ("html", "svg")]
    if _CARRIER_EVAL_RE.search(html or ""):
        shapes += [s for s in _CARRIER_SHAPES if s[0] == "js"]
    if _CARRIER_URL_RE.search(html or ""):
        shapes += [s for s in _CARRIER_SHAPES if s[0] == "url"]
    if _CARRIER_MXSS_RE.search(html or ""):
        shapes += [s for s in _CARRIER_SHAPES if s[0] == "mxss"]
    if _CARRIER_MODULE_RE.search(html or ""):
        shapes += [s for s in _CARRIER_SHAPES if s[0] == "data-module"]
    return tuple(shapes)


def _carrier_token(marker: str) -> str:
    """Deterministic decimal token the carrier dialogs carry (Phase 226).

    Derived from the marker so every carrier shape and every dialog check
    agree, and reproducible across calls.  Always exactly ten digits, no
    leading zero (``alert(0123...)`` would be a legacy-octal SyntaxError in
    sloppy mode).  Ten random digits make an exact-match collision with
    anything else a page might alert negligible, and the value carries no
    quotes, spaces or percent-encoded characters -- the form survives every
    string/attribute interpolation context our carrier shapes ride through.
    """
    import hashlib
    h = int(hashlib.sha256(marker.encode("utf-8")).hexdigest()[:12], 16)
    return str(1_000_000_000 + (h % 9_000_000_000))


def _normalize_harvest(raw: dict, url: str, max_names: int = 200,
                       max_urls: int = 50, max_routes: int = 25) -> dict:
    """Phase 196: normalize one harvest -> (names, same-origin resource URLs,
    hash routes).

    The raw evaluate result is untrusted page output: names are kept
    non-empty strings only; resource URLs must parse as http(s) AND match
    the target's host exactly (the operator named THIS host -- a
    third-party analytics call is someone else's system, mirroring the
    Phase 176l import scope rule).  Both lists dedup in first-seen order
    and are capped.
    """
    from urllib.parse import urlparse
    out: dict = {"names": [], "resource_urls": [], "routes": []}
    if not isinstance(raw, dict):
        return out
    host = urlparse(url).netloc.lower()
    seen_n: set = set()
    for n in (raw.get("names") or []):
        if isinstance(n, str) and n.strip() and n not in seen_n:
            seen_n.add(n)
            out["names"].append(n)
            if len(out["names"]) >= max_names:
                break
    seen_u: set = set()
    for u in (raw.get("urls") or []):
        if not isinstance(u, str):
            continue
        p = urlparse(u)
        if p.scheme not in ("http", "https") or p.netloc.lower() != host:
            continue
        clean = u.split("#", 1)[0]
        if clean in seen_u:
            continue
        seen_u.add(clean)
        out["resource_urls"].append(clean)
        if len(out["resource_urls"]) >= max_urls:
            break
    # Phase 210: the hash routes the RENDERED page links to.  A SPA on hash
    # location strategy (Angular `useHash`) renders its nav as href="#/search",
    # and a fragment never reaches the server -- so an HTTP-only discovery
    # pass cannot learn these pages exist, while the router does read them and
    # they are where client-side sinks live.  Measured on OWASP Juice Shop
    # 20.2.0: the crawl path finds these by mining the bundle, but --discover
    # and the Agent-facing xssentinel_discover returned nothing route-shaped.
    #
    # Same-origin is structural, not filtered: the selector only yields hrefs
    # that start with "#/", so joining one to the rendered URL cannot leave
    # that origin.  The fragment is kept INTACT (unlike resource_urls, where
    # it is stripped): "?q=" inside the fragment is the whole point.
    seen_r: set = set()
    root = url.split("#", 1)[0]
    for r in (raw.get("routes") or []):
        if not isinstance(r, str) or not r.startswith("#/"):
            continue
        target = root + r
        if target in seen_r:
            continue
        seen_r.add(target)
        out["routes"].append(target)
        if len(out["routes"]) >= max_routes:
            break
    return out


def _query_param_names(url: str) -> list:
    """Ordered, de-duplicated query parameter names of ``url``."""
    from urllib.parse import urlparse, parse_qsl
    try:
        pairs = parse_qsl(urlparse(url).query, keep_blank_values=True)
    except Exception:
        return []
    names: list = []
    seen: set = set()
    for key, _value in pairs:
        if key and key not in seen:
            seen.add(key)
            names.append(key)
    return names


def _with_param_value(url: str, name: str, value: str) -> str:
    """Return ``url`` with query parameter ``name`` set to ``value``.

    Every other parameter keeps its original value so pages that branch on
    them still reach the same code path.
    """
    from urllib.parse import urlparse, urlunparse, urlencode, parse_qsl
    parsed = urlparse(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    out = [(k, value if k == name else v) for k, v in pairs]
    if not any(k == name for k, _v in pairs):
        out.append((name, value))
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path,
                       parsed.params, urlencode(out), ""))


def _hash_route_query(url: str) -> str:
    """Query string carried inside the URL fragment, or ``""``.

    ``http://h/#/search?q=1`` -> ``q=1``.  A fragment without a ``?``
    (``#/search``) yields ``""``.
    """
    from urllib.parse import urlparse
    try:
        frag = urlparse(url).fragment
    except Exception:
        return ""
    if not frag:
        return ""
    _, sep, query = frag.partition("?")
    return query if sep else ""


def _hash_param_names(url: str) -> list:
    """Ordered, de-duplicated names of the fragment-carried parameters."""
    from urllib.parse import parse_qsl
    try:
        pairs = parse_qsl(_hash_route_query(url), keep_blank_values=True)
    except Exception:
        return []
    names: list = []
    seen: set = set()
    for key, _value in pairs:
        if key and key not in seen:
            seen.add(key)
            names.append(key)
    return names


def _with_hash_param_value(url: str, name: str, value: str) -> str:
    """Set a fragment-carried parameter, keeping the route path intact.

    ``http://h/#/search?q=1`` + ``name='q'`` + ``value=MK`` becomes
    ``http://h/#/search?q=MK``.  The ``/search`` route must survive: drop it
    and the SPA renders a different view (usually its 404), so the sink is
    never reached and the probe silently proves nothing.
    """
    from urllib.parse import urlparse, urlunparse, urlencode, parse_qsl
    parsed = urlparse(url)
    route, sep, query = parsed.fragment.partition("?")
    pairs = parse_qsl(query, keep_blank_values=True) if sep else []
    out = [(k, value if k == name else v) for k, v in pairs]
    if not any(k == name for k, _v in pairs):
        out.append((name, value))
    new_fragment = route + "?" + urlencode(out)
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path,
                       parsed.params, parsed.query, new_fragment))


def _auth_cookie_dicts(cookies: list, url: str) -> list[dict]:
    """Build the cookie dicts Playwright's ``add_cookies`` wants.

    Phase 174: ``url`` and ``path`` are **mutually exclusive** for Playwright.
    Passing a bare ``path`` next to ``url`` makes the whole call raise
    "Cookie should have either url or path", which is how this used to fail:
    the old code always set ``path`` and then ALSO set ``url`` whenever the
    cookie carried no domain -- exactly the manual ``--cookie`` jar -- so the
    batch was rejected, the exception was swallowed into a debug line, and the
    browser session stayed silently anonymous.  Authenticated scans then
    rendered 403 route shells and every sink behind a login was invisible
    (measured on Juice Shop's server-side XSS challenge, Phase 173).

    So: domain present -> {domain, path}; domain absent -> {url} and no path.
    """
    from urllib.parse import urlparse
    origin = "{0.scheme}://{0.netloc}".format(urlparse(url))
    out: list[dict] = []
    for c in cookies:
        cd = {"name": c.get("name"), "value": c.get("value", "")}
        if c.get("domain"):
            cd["domain"] = c["domain"]
            cd["path"] = c.get("path") or "/"
        else:
            cd["url"] = origin
        out.append(cd)
    return out


# Phase 226: executable carrier shapes for the confirmation wave.
#
# Wave 0 delivers a BARE marker: it answers "does this source reach a sink"
# for every channel, including ones that build the payload themselves
# (``iframe.src = 'javascript:' + q``).  A bare token, though, arrives
# intact even through a sanitizer -- it contains nothing to strip -- so a
# reachability hit alone cannot tell "attacker code would run here" from
# "inert text landed in innerHTML" (measured: range6's safe twin, where
# DOMPurify strips the payload but the marker survived as text and the
# engine claimed "marker executed").
#
# So when a hit stands and no dialog has been observed, the same channel is
# replayed with these shapes; ONLY a dialog fired by the page's own code
# earns "browser-executed".  Shape order matters: HTML first (innerHTML/
# document.write/jQuery family -- most common), then the JS shape (eval /
# setTimeout(string) / Function family), then the URL scheme (iframe.src
# family; measured executable in Phase 163).
#
# The alert argument is a NUMBER (%d), not a quoted string, and that is a
# measured design requirement, not taste: range4's fixture reflects the
# param into a single-quoted JS config line (`{q: '{value}'}`), so a
# carrier containing `'` closes the string and the whole script fails
# syntax -- the page never runs, no dialog fires, and a genuinely
# vulnerable page measures as delivery-only.  A decimal token survives
# every string/attribute context a real app interpolates into.
_CARRIER_SHAPES = (
    ("html", "<img src=x onerror=alert(%d)>"),
    # Phase 341: ``img@onerror`` needs the image request to FAIL, i.e. a
    # real HTTP round trip, so its dialog lands at (round trip + render)
    # rather than at render.  Measured on range5's Lit page
    # (dev/_carrier_sync_probe.py, real Chromium):
    #
    #     404 round trip     html carrier fires at     svg carrier fires at
    #          0ms                  60ms                     49ms
    #       1100ms                1162ms                     50ms
    #
    # The engine reads the dialog channel a fixed settle after navigation,
    # so on a slow or contended target the html carrier's execution was read
    # as "delivery, no execution" -- a SILENT downgrade of a browser-
    # confirmed positive (range5 async failed 2/33 runs this way; reproduced
    # deterministically 3/3 in dev/_r5_onerror_engine_repro.py).
    #
    # ``svg@onload`` fires when the element is INSERTED, with no network
    # dependency, so it lands inside the settle on any target.  It sits
    # second rather than first on purpose: when the html carrier already
    # fires (the common case) it wins the same way it always did and this
    # shape costs nothing; it only pays when html's dialog is late.
    ("svg", "<svg onload=alert(%d)>"),
    ("js", "alert(%d)"),
    ("url", "javascript:alert(%d)"),
    # Phase 265: range6 measured this form/math/mglyph namespace-confusion
    # shape survives DOMPurify 2.0.7 and is stripped by 3.4.17.  The generic
    # html/js/url carriers cannot get through either build, so without this
    # shape a KNOWN-vulnerable sanitizer page could only ever earn a low
    # delivery hint.  The page's own dialog is still the proof.
    ("mxss", "<form><math><mtext></form><form><mglyph><style></math>"
             "<img src onerror=alert(%d)>"),
    # Phase 319: dynamic `import(query)` (XSSMaze codeexec-1) executes a
    # data: module -- the module's code runs in the page's own realm and the
    # dialog is the page's own.  No other shape loads as a module.
    ("data-module", "data:text/javascript,alert(%d)"),
)


_CARRIER_EVAL_RE = re.compile(
    r"\beval\s*\(|new\s+Function\s*\(|setTimeout\s*\(\s*['\"]|"
    r"setInterval\s*\(\s*['\"]", re.I)


_CARRIER_URL_RE = re.compile(
    r"location\.(?:assign|replace|href)\s*=|window\.open\s*\(|"
    r"javascript:", re.I)


_CARRIER_MXSS_RE = re.compile(r"sanitiz|DOMPurify|mXSS|mglyph", re.I)


_CARRIER_MODULE_RE = re.compile(r"\bimport\s*\(|type\s*=\s*['\"]module", re.I)
