"""Dynamic DOM-XSS engine (real browser, Playwright).

The static analyzer in `dom.py` *guesses* by regex-matching source->sink in the
page source.  That is heuristic: it cannot tell whether the tainted value
actually reaches the sink at runtime, and it misses compiled framework output
or dynamically-built sinks.  This module closes that gap by **executing** the
page in a real headless browser:

  1. Inject a UNIQUE marker into the attacker-controllable *source*
     (location.hash / location.search / document.cookie / postMessage).
  2. Instrument the dangerous sinks (innerHTML, document.write, eval/Function,
     location.*, jQuery .html/.append/..., setAttribute on* ..., window.open)
     with an init script that runs BEFORE the page's own scripts.
  3. When the marker reaches a sink, record the hit -- and then try to make
     the PAGE ITSELF execute, with executable carrier payloads
     (`_CARRIER_SHAPES`) on the same channel.  Only a dialog fired by the
     page's own code earns the "browser-executed" tier; everything else is
     reported as delivery evidence at a graded severity.

Phase 226 (measured on range6, GATE_STATUS.md): step 2's instrumentation
used to fire ``alert(MARKER)`` ITSELF on every hit, so "executed" was
circular -- the engine's own dialog was the "hard proof", and sanitized
text reaching innerHTML claimed "DOM XSS CONFIRMED".  Delivery to a sink
and execution are different measurements now, and the tiers say which one
was obtained.  If Playwright is unavailable, `analyze()` returns [] and
the caller falls back to the static heuristic.

This is the "real DOM engine" upgrade over static taint analysis.

Phase 417 split the JS/asset layer into ``dom_assets.py`` and the pure
predicates into ``dom_probes.py``.  This file keeps the analyzer and the
browser lifecycle **on purpose**: tests patch ``get_shared_browser`` and
``_recover_nav`` on this module's namespace, and the class resolves those
as globals here.  Moving them into a package would make those patches
land on an attribute nobody reads.
"""

import atexit
import json
import logging
import os
import re
import secrets
import sys
import threading
import time

from .stealth import marker as _stem_marker

from .dom_assets import (
    _ASYNC_PAGE_RE as _ASYNC_PAGE_RE,
    _CAN_EXEC_RE as _CAN_EXEC_RE,
    _CLIENT_JS_RE as _CLIENT_JS_RE,
    _DOM_CARRIER_WAVE_MAX as _DOM_CARRIER_WAVE_MAX,
    _DOM_PROBE_BUDGET_S as _DOM_PROBE_BUDGET_S,
    _DOM_SETTLE_ASYNC_MS as _DOM_SETTLE_ASYNC_MS,
    _DOM_SETTLE_MS as _DOM_SETTLE_MS,
    _DOM_SETTLE_QUICK_MS as _DOM_SETTLE_QUICK_MS,
    _EXT_SCRIPT_RE as _EXT_SCRIPT_RE,
    _HTML_EXEC_RE as _HTML_EXEC_RE,
    _INLINE_SCRIPT_RE as _INLINE_SCRIPT_RE,
    _MAX_SEARCH_PARAM_PROBES as _MAX_SEARCH_PARAM_PROBES,
    _WRITE_FACE_DENY as _WRITE_FACE_DENY,
    _WRITE_FACE_FILL_JS as _WRITE_FACE_FILL_JS,
    _WRITE_FACE_LOGGER_JS as _WRITE_FACE_LOGGER_JS,
    _WRITE_FACE_MARK as _WRITE_FACE_MARK,
    _WRITE_FACE_MAX_FACES as _WRITE_FACE_MAX_FACES,
    _WRITE_FACE_PICK_JS as _WRITE_FACE_PICK_JS,
    _WRITE_FACE_SETTLE_MS as _WRITE_FACE_SETTLE_MS,
    _init_script as _init_script,
    interaction_dispatch_js as interaction_dispatch_js,
)

from .dom_probes import (
    _CARRIER_EVAL_RE as _CARRIER_EVAL_RE,
    _CARRIER_MODULE_RE as _CARRIER_MODULE_RE,
    _CARRIER_MXSS_RE as _CARRIER_MXSS_RE,
    _CARRIER_SHAPES as _CARRIER_SHAPES,
    _CARRIER_URL_RE as _CARRIER_URL_RE,
    _auth_cookie_dicts as _auth_cookie_dicts,
    _carrier_token as _carrier_token,
    _hash_param_names as _hash_param_names,
    _hash_route_query as _hash_route_query,
    _normalize_harvest as _normalize_harvest,
    _query_param_names as _query_param_names,
    _with_hash_param_value as _with_hash_param_value,
    _with_param_value as _with_param_value,
    carrier_shapes as carrier_shapes,
    dom_settle_ms as dom_settle_ms,
    page_can_run_sink as page_can_run_sink,
    page_has_client_js as page_has_client_js,
    page_has_external_script as page_has_external_script,
    page_source_hints as page_source_hints,
)

_log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Shared headless browser (Phase 38 / P1-6): ONE Chromium per THREAD, reused
# across analyze() and verify_headless() calls.  Launching a browser costs
# ~1-2s and the old code paid it for every single confirmation.  Instances
# are thread-local (playwright sync objects are thread-bound) and registered
# for atexit cleanup.  Callers own PAGES, never the browser: create pages
# freely and close them; do NOT close the shared browser.
# ---------------------------------------------------------------------------
_TLS = threading.local()


_ALL_BROWSERS: list[tuple] = []


_BROWSER_LOCK = threading.Lock()


def get_shared_browser():
    """Return a thread-bound, reused headless Chromium instance."""
    b = getattr(_TLS, "browser", None)
    if b is not None:
        try:
            if b.is_connected():
                return b
        except Exception:
            pass
        # Phase 224: a DEAD thread-local browser (Chromium crashed / was
        # OOM-killed / died with host pressure) used to be a one-way door.
        # Its playwright instance left a greenlet loop parked in THIS
        # thread, so the _loop_running() guard below refused every later
        # launch and every analyze()/verify_headless()/harvest() in this
        # thread silently returned nothing for the rest of the process --
        # the silent-FN direction.  Measured as the test_range5 live-pair
        # flake ("all findings: []" after a 13h suite run;
        # dev/_stale_browser_probe.py reproduces it deterministically).
        # Unwind the stale instance FIRST: shutdown_thread_browser() parks
        # the old loop out of the way (verified: loop stops, relaunch
        # succeeds -- dev/_stale_unwind_probe.py), then the launch below
        # runs clean.
        shutdown_thread_browser()
    # Playwright's sync API runs its asyncio loop *in the calling thread*
    # (greenlet-based).  Starting it while a loop is already running here
    # corrupts that loop and breaks every later asyncio.run() in the
    # process -- refuse loudly instead; callers catch and degrade to static
    # analysis.
    if _loop_running():
        raise RuntimeError(
            "cannot start Playwright sync API: this thread already has a "
            "running event loop (would break asyncio.run() afterwards); "
            "use dom_engine='static' or run from a loop-free thread")
    from playwright.sync_api import sync_playwright
    pw = sync_playwright().start()
    # Phase 346: a FAILED launch must not leak the driver.  ``pw`` was
    # recorded in _TLS only after a successful launch, so when launch()
    # raised (chromium never installed, a sandbox denying temp dirs, an AV
    # quarantine of the driver) the instance was unreachable: node.exe kept
    # running and playwright's greenlet loop stayed parked in this thread,
    # which makes every later asyncio.run() here raise "cannot be called
    # from a running event loop" -- shutdown_thread_browser() could not
    # unwind it because nothing pointed at it.  Measured 2026-10-31: with
    # %TEMP% unwritable, _loop_running() was True before AND after
    # shutdown_thread_browser(), and the driver process survived.
    # Stopping here keeps the failure a failure instead of poisoning the
    # rest of the process's async capability.
    try:
        b = pw.chromium.launch(args=["--no-sandbox"])
    except BaseException:
        try:
            pw.stop()
        except Exception:
            # stop() failing must not mask the original launch error --
            # that error is the thing the caller needs to read.
            pass
        raise
    _TLS.pw = pw
    _TLS.browser = b
    with _BROWSER_LOCK:
        _ALL_BROWSERS.append((pw, b))
    return b


def _loop_running() -> bool:
    """True when the calling thread currently has a *running* asyncio loop."""
    import asyncio
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


def shutdown_thread_browser() -> None:
    """Stop THIS thread's shared Playwright instance, if any.

    The shared browser exists to amortize Chromium startup across scans, but
    its sync API leaves the thread's asyncio loop permanently running -- any
    later ``asyncio.run()`` in the same thread then fails with "cannot be
    called from a running event loop".  Embedders and test harnesses that
    mix sync Playwright with asyncio must call this when done with dynamic
    DOM analysis to unwind the loop.
    """
    pw = getattr(_TLS, "pw", None)
    b = getattr(_TLS, "browser", None)
    if pw is None and b is None:
        return
    with _BROWSER_LOCK:
        _ALL_BROWSERS[:] = [
            (p, br) for (p, br) in _ALL_BROWSERS if p is not pw]
    _TLS.pw = None
    _TLS.browser = None
    if b is not None:
        try:
            b.close()
        except Exception:
            pass
    if pw is not None:
        try:
            pw.stop()  # stops the greenlet-driven loop in this thread
        except Exception:
            pass


@atexit.register
def _shutdown_shared_browsers():
    """Best-effort cleanup of every thread's browser at interpreter exit."""
    with _BROWSER_LOCK:
        instances, _ALL_BROWSERS[:] = _ALL_BROWSERS[:], []
    for pw, b in instances:
        try:
            b.close()
        except Exception:
            pass
        try:
            pw.stop()
        except Exception:
            pass


# Phase 200: budget for the post-failure recovery navigation (see
# _recover_nav).  Measured at 0.02s against a silent server -- 5s is a
# bound, not an expectation; about:blank needs no network round-trip, so
# hitting this cap means the BROWSER is wedged, not the target.
_RECOVER_TIMEOUT_S = 5000


def _recover_nav(page) -> None:
    """Cancel a failed/provisional navigation so the page is evaluable again.

    Phase 200, measured (dev/_silent_nav_probe.py, three branches against a
    server that accepts and never responds):

      A  goto(wait_until="commit", timeout=2s) raises after 2.02s, then
         ``page.evaluate`` blocks **763s** -- Chromium keeps the navigation
         provisional and Playwright's evaluate waits for an execution
         context that never arrives (probe A ended with "Execution context
         was destroyed").  In the field this was a 436s stall inside
         scan_endpoint('/evt'), and faulthandler could not name it: the
         thread sits in Playwright's greenlet event loop, so the dump shows
         asyncio frames and nothing about the page.
      B  after the same failed goto, ``page.goto("about:blank")`` returns
         in **0.02s** and the following evaluate in **0.0s**.
      C  control evaluate without a dangling navigation: 0.0s.

    Best-effort by design: if the recovery navigation itself fails the
    page is left as-is and the caller's next Playwright call raises
    normally -- recovery must never turn one failure into a crash.
    """
    try:
        page.goto("about:blank", timeout=_RECOVER_TIMEOUT_S)
    except Exception:
        pass


class DynamicDomAnalyzer:
    """Runs a real headless browser to confirm DOM-XSS sinks execute."""

    def __init__(self, timeout: int = 20, headless: bool = True,
                 auth_headers: dict | None = None,
                 auth_cookies: list | None = None,
                 auth_local_storage: dict | None = None):
        # `timeout` is in SECONDS (caller-facing). Playwright's goto/wait APIs
        # expect MILLISECONDS, so we multiply at the boundary below.
        self.timeout = timeout
        self.headless = headless
        # Phase 150: replicate the authenticated session in the browser.
        # requests.Session headers/cookies never reach Playwright on their
        # own; without them the confirmation layer visits authenticated
        # routes anonymously (401 / login wall) and every sink behind the
        # login is invisible to it.
        self.auth_headers: dict = dict(auth_headers or {})
        self.auth_cookies: list = list(auth_cookies or [])
        # SPA route guards commonly read the token from localStorage even
        # when API calls authenticate via cookie/header (observed: Juice
        # Shop renders its 403 route shell with a valid session cookie).
        # Seeded via init script, SCOPED to the scan origin -- an init
        # script runs in every frame, and localStorage is per-origin, so
        # an unscoped seed would copy the session token into the storage
        # of any third-party origin the page embeds.
        self.auth_local_storage: dict = dict(auth_local_storage or {})

    @staticmethod
    def _marker_field(body: str, marker: str) -> str:
        """The API field that carried the marker, parsed out of the body.

        JSON and form bodies both work, and a wrong answer here is worse
        than none: the stored layer injects INTO this field name, and the
        control's own id is often not the API field (Juice Shop: control id
        "complaintMessage", API field "message").
        """
        if not body or marker not in body:
            return ""
        import json as _json
        from urllib.parse import parse_qs
        text = body.strip()
        if text[:1] in ("{", "["):
            try:
                data = _json.loads(text)
            except Exception:
                data = None
            if isinstance(data, dict):
                # Nested leaves are checked BEFORE the top level: a marker
                # inside {"user":{"bio":...}} also matches str({"bio":...}),
                # and the leaf is where the marker actually travelled.
                # (Honest limit, recorded: the stored layer injects a flat
                # {field: payload} body, so a nested face may not reproduce
                # the shape on injection -- the round-trip then confirms
                # nothing, which is the correct outcome.)
                for k, v in data.items():
                    if isinstance(v, dict):
                        for k2, v2 in v.items():
                            if marker in str(v2):
                                return str(k2)
                for k, v in data.items():
                    if marker in str(v):
                        return str(k)
        try:
            for k, vals in parse_qs(text, keep_blank_values=True).items():
                if any(marker in str(v) for v in vals):
                    return str(k)
        except Exception:
            pass
        return ""

    def _reap_write_faces(self, page, page_url: str, host: str) -> list:
        """Phase 241: observe the write requests the page emits for itself.

        Fills every named text control with a marker derived from the field
        name, clicks a deny-list-filtered bounded set of buttons, and keeps
        the requests whose BODY carries the marker.  Attribution is by
        marker presence (the socket.io/analytics traffic that also flows
        through has no marker), so what comes back is evidence, not a guess.

        Returns ``[{"method","url","field","encoding"}]``, same-origin only.
        """
        import json as _json
        from urllib.parse import urljoin, urlparse
        faces: list = []
        try:
            page.evaluate(_WRITE_FACE_LOGGER_JS)
        except Exception as e:
            _log.debug("dom: write-face logger install failed (%s)",
                       type(e).__name__, exc_info=True)
            return faces
        try:
            filled = page.evaluate(
                _WRITE_FACE_FILL_JS % _json.dumps(_WRITE_FACE_MARK))
        except Exception as e:
            _log.debug("dom: write-face fill failed (%s)",
                       type(e).__name__, exc_info=True)
            return faces
        if not filled:
            return faces
        try:
            clicked = page.evaluate(
                _WRITE_FACE_PICK_JS % _json.dumps(list(_WRITE_FACE_DENY)))
            page.wait_for_timeout(_WRITE_FACE_SETTLE_MS)
            if clicked:
                _log.debug("dom: write-face probe clicked %r on %s",
                           clicked, page_url)
        except Exception as e:
            _log.debug("dom: write-face interaction failed (%s)",
                       type(e).__name__, exc_info=True)
        try:
            log = page.evaluate("window.__wf_log || []") or []
        except Exception:
            log = []
        if not isinstance(log, list):
            return faces
        seen: set = set()
        for entry in log:
            if not isinstance(entry, dict):
                continue
            body = entry.get("body") or ""
            if _WRITE_FACE_MARK not in body:
                continue                     # not our write
            method = (entry.get("method") or "GET").upper()
            if method in ("GET", "HEAD", "OPTIONS"):
                continue                     # a read, not a write face
            try:
                abs_url = urljoin(page_url, entry.get("url") or "")
                p = urlparse(abs_url)
            except Exception:
                continue
            if p.scheme not in ("http", "https") or p.netloc.lower() != host:
                continue                     # same-origin rule (Phase 176l)
            field = self._marker_field(body, _WRITE_FACE_MARK)
            if not field:
                for name in filled:
                    if name and name in body:
                        field = name
                        break
            encoding = "json" if body.lstrip()[:1] in ("{", "[") else "form"
            key = (method, abs_url, field, encoding)
            if key in seen:
                continue
            seen.add(key)
            faces.append({"method": method, "url": abs_url, "field": field,
                          "encoding": encoding})
            if len(faces) >= _WRITE_FACE_MAX_FACES:
                break
        return faces

    def harvest(self, url: str, write_faces: bool = False) -> dict:
        """Phase 196: render ``url`` once and harvest the input face the
        RENDERED page exposes.

        Static mining guesses parameter names from a static wordlist; an
        SPA builds its forms and fires its API calls in the browser, where
        the static HTML never showed them.  One render yields:

          * ``names`` -- form/textarea/select/button field names of the
            live DOM, merged into the param-mining wordlist by the caller;
          * ``resource_urls`` -- the URLs the page itself fetched
            (``performance`` resource entries), same-origin filtered (the
            operator named this host; a third-party analytics call is
            someone else's system), deduped, capped -- SPA API endpoints
            nobody would have guessed.
          * ``routes`` -- hash routes the rendered page links to
            (``href="#/..."``).  The fragment is kept, because that is where
            the router reads its parameters from (Phase 210).

        Auth state (headers/cookies/localStorage) applies so authenticated
        pages render exactly as a victim sees them.  Best-effort: every
        failure degrades to an empty dict.
        """
        empty: dict = {"names": [], "resource_urls": [], "routes": []}
        if not self.available():
            return empty
        try:
            browser = get_shared_browser()
            page = browser.new_page(
                extra_http_headers=self.auth_headers or None)
        except Exception as e:
            # Phase 224: same never-silent rule as analyze() -- "no live
            # input face was harvested" and "the browser could not start"
            # must not look identical in the logs.
            _log.warning("dom: harvest could not open a page for %s "
                         "(%s: %s)", url, type(e).__name__, e)
            return empty
        try:
            if self.auth_cookies:
                try:
                    page.context.add_cookies(
                        _auth_cookie_dicts(self.auth_cookies, url))
                except Exception:
                    pass
            if self.auth_local_storage:
                try:
                    import json as _json
                    from urllib.parse import urlparse as _up
                    origin = "{0.scheme}://{0.netloc}".format(_up(url))
                    pairs = "; ".join(
                        "try { window.localStorage.setItem(%s, %s); "
                        "} catch (e) {}"
                        % (_json.dumps(k), _json.dumps(v))
                        for k, v in self.auth_local_storage.items())
                    page.add_init_script(
                        "if (location.origin === %s) { %s }"
                        % (_json.dumps(origin), pairs))
                except Exception:
                    pass
            try:
                page.goto(url, wait_until="commit",
                          timeout=int(self.timeout * 1000))
            except Exception:
                # Phase 200: same provisional-navigation trap as
                # _bounded_goto -- harvest's page.evaluate below would
                # otherwise block up to 763s (measured) on a page whose
                # navigation never committed.  A recovery to about:blank
                # costs 0.02s and the evaluate then honestly reports the
                # empty harvest (no render => no live input face).
                _recover_nav(page)
            try:
                page.wait_for_timeout(getattr(self, "_settle_ms", _DOM_SETTLE_MS))
            except Exception:
                pass
            try:
                raw = page.evaluate(r"""
(function(){
  var names = [];
  try {
    // Phase 241 fix: formcontrolname too.  Angular template-driven forms
    // bind controls by formcontrolname and often carry no name attribute
    // at all -- measured on Juice Shop (4 controls, 0 with name), where
    // the name-only selector made this harvest blind on a modern Material
    // app, which is exactly what it exists for.  ids are NOT collected:
    // mat-input-1 in a mining wordlist is noise.
    document.querySelectorAll(
      "input[name],textarea[name],select[name],button[name],"
      + "input[formcontrolname],textarea[formcontrolname],"
      + "select[formcontrolname],input[id],textarea[id],select[id]"
    ).forEach(function(e){
      var n = e.getAttribute("name") || e.getAttribute("formcontrolname");
      if (!n) {
        n = e.getAttribute("id") || '';
        // Framework-generated ids are noise in a mining wordlist.
        if (/^(mat|cdk|ng|input|elec)-/i.test(n)) return;
      }
      if (n) names.push(n);
    });
  } catch(e) {}
  var urls = [];
  try {
    (performance.getEntriesByType("resource") || []).forEach(function(r){
      if (r && r.name) urls.push(r.name);
    });
  } catch(e) {}
  var routes = [];
  try {
    document.querySelectorAll('a[href^="#/"]').forEach(function(a){
      var h = a.getAttribute("href");
      if (h) routes.push(h);
    });
  } catch(e) {}
  return {names: names, urls: urls, routes: routes};
})()
""")
            except Exception:
                return empty
            faces: list = []
            if write_faces:
                # Phase 241: opt-in (clicking real UI has side effects).
                from urllib.parse import urlparse as _up
                faces = self._reap_write_faces(
                    page, page.url, _up(url).netloc.lower())
        finally:
            try:
                page.close()
            except Exception:
                pass
        result = _normalize_harvest(raw, url)
        result["write_faces"] = faces
        return result

    @staticmethod
    def available() -> bool:
        try:
            import importlib.util as u
            return u.find_spec("playwright") is not None
        except Exception:
            return False

    def _probes(self, url: str, marker: str) -> list:
        """Build delivery probes: how to push the marker into each source.

        Covers the full set of DOM taint sources defined by OWASP:
          * location.hash / location.search / location.href / location.pathname
          * document.referrer (via Referer header injection)
          * document.cookie
          * window.name (cross-page persistence)
          * postMessage

        Phase 352: when the caller supplied the page text, probes are gated by
        the sources the page actually READS.  A page that never mentions
        ``document.cookie`` cannot be reached through a cookie, so paying a
        navigation + 700ms settle for that probe buys nothing.  The gate falls
        back to the full set when no text is available (the pure probe-URL
        tests and any caller that cannot supply a body), and external bundles
        keep hash+search because a compiled router's source read is not
        visible in the HTML.
        """
        from urllib.parse import urlparse, urlunparse, quote
        probes = []
        parsed = urlparse(url)
        base = url.split("#")[0].split("?")[0]
        hints = page_source_hints(getattr(self, "_caller_page_text", "") or "")
        gated = bool(getattr(self, "_caller_page_text", ""))
        # A/B switch for benchmark bisects: XSS_DOM_SOURCE_GATE=0 restores the
        # pre-Phase-352 full probe set byte-for-byte.
        if os.environ.get("XSS_DOM_SOURCE_GATE", "1") == "0":
            gated = False
        if not gated:
            hints = {k: True for k in hints}
        # location.hash
        if not gated or hints["hash"] or hints["external"] or "#" in url:
            probes.append({"kind": "goto", "url": base + "#" + marker,
                           "source": "location.hash"})
        # location.search
        # NOTE: ``base`` has already been stripped of both the fragment and
        # the query, so the separator must be derived from ``base`` -- not
        # from the original ``url``.  Deriving it from ``url`` produced
        # ``http://h/p&__xss__=MK`` for every input that carried a query
        # string, i.e. a path with no query at all, which silently disabled
        # this probe on every URL a real scan visits.
        sep = "&" if "?" in base else "?"
        if not gated or hints["search"] or hints["external"]:
            probes.append({"kind": "goto", "url": base + sep + "__xss__=" + marker,
                           "source": "location.search", "param": "__xss__"})
        # A page reads a *specific* parameter (``?q=``), so the generic
        # ``__xss__`` probe above only helps pages that read any parameter.
        # Replay the original query with each real parameter's value swapped
        # for the marker; capped so the browser cost stays bounded.
        if not gated or hints["search"] or hints["external"]:
            for name in _query_param_names(url)[:_MAX_SEARCH_PARAM_PROBES]:
                if name == "__xss__":
                    continue
                probes.append({"kind": "goto",
                               "url": _with_param_value(url, name, marker),
                               "source": "location.search",
                               "param": name})
        # SPA hash routing: the parameters live inside the fragment
        # (``#/search?q=``).  Nothing above reaches them -- ``base`` has the
        # fragment stripped, ``urlparse().query`` is empty, and an HTTP
        # request never carries the fragment at all.  The page's own router
        # is the only thing that ever sees these values, which is precisely
        # the DOM-XSS case.  Verified against OWASP Juice Shop, where both
        # hash-routed XSS went undetected without this probe.
        # Phase 213: the delivered KEY rides back on the finding
        # (``q@hash`` -- source-qualified, NOT a query parameter: no HTTP
        # request ever sees it, so report/poc/verify_fix must not treat it
        # as one).  Without it the report's param column was empty and the
        # fixer could not tell which key to escape.
        if not gated or hints["hash"] or hints["external"]:
            for name in _hash_param_names(url)[:_MAX_SEARCH_PARAM_PROBES]:
                probes.append({"kind": "goto",
                               "url": _with_hash_param_value(url, name, marker),
                               "source": "location.hash",
                               "param": name + "@hash"})
        # location.href (full URL reflected as-is)
        if not gated or hints["href"]:
            href_url = base + sep + "__xss__=" + quote(marker) + "#" + marker
            probes.append({"kind": "goto", "url": href_url,
                           "source": "location.href"})
        # location.pathname (path segment injected)
        if not gated or hints["path"]:
            path_marker = base.rstrip("/") + "/" + quote(marker, safe="")
            probes.append({"kind": "goto", "url": path_marker,
                           "source": "location.pathname"})
        # document.referrer (set via Referer header on navigation)
        origin = urlunparse((parsed.scheme, parsed.netloc, "", "", "", ""))
        if not gated or hints["referrer"]:
            probes.append({"kind": "referer", "url": url, "origin": origin,
                           "referer_value": base + sep + "__xss__=" + quote(marker) + "#" + marker,
                           "source": "document.referrer"})
        # document.cookie
        if not gated or hints["cookie"]:
            probes.append({"kind": "cookie", "url": url, "origin": origin,
                           "source": "document.cookie"})
        # window.name (persists across navigations within the same tab)
        if not gated or hints["window_name"]:
            probes.append({"kind": "window_name", "url": url,
                           "source": "window.name"})
        # postMessage
        if not gated or hints["postmessage"]:
            probes.append({"kind": "postmsg", "url": url, "source": "postMessage"})
        return probes

    def _bounded_goto(self, page, url: str, deadline: float) -> None:
        """Navigate with ``commit`` and a budget-capped timeout.

        Phase 148 fixed two unbounded-cost holes (see below).  Phase 155
        replaces the *wait shape* itself, on measurement:

          pos-sri-01 / pos-importmap-01 (pages loading cdn.example) cost
          32s each -- 27.2s of the 32.3s was inside ``page.goto``, only
          2.1s was the settle floor.  A classic ``<script src>`` blocks
          the parser, so DOMContentLoaded does not fire until that
          third-party resource resolves or fails; with a nav timeout of
          20s the 30s probe budget was spent after 2-3 probes, i.e. the
          page shape silently decided how many probes could run at all.

        ``commit`` returns as soon as the navigation commits.  The page's
        own scripts still execute (they run while parsing, which the
        existing per-probe settle covers -- this engine reads sink hits
        after that settle, not at navigation completion).  Measured on 25
        benchmark cases, domcontentloaded vs commit, same settle:

          * findings identical on all 25 (pos-dom-01..08 keep their
            dom_dynamic hits);
          * CDN-blocked families 31.6s -> 11.3s AND 2-3 probes -> all 8;
          * every other case unchanged (+-0.1s).

        Not waiting for DOMContentLoaded has one real consequence: an
        inline sink placed *after* a slow external script needs that
        script to resolve first, and we no longer wait for it.  That is
        the same trade the probe budget already makes (previously such a
        page consumed the whole budget and skipped its remaining
        probes); we take the bounded, uniform cost instead.

        IGNORED-PREMISE NOTE: "wait for readyState instead" was measured
        too (variant C: commit + readyState poll capped at 5s) and buys
        nothing -- readyState stays 'loading' for exactly as long as
        DOMContentLoaded was blocked: 27s, 6 probes.

        Phase 200 (measured, dev/_silent_nav_probe.py): when goto fails
        against a server that accepts the connection but never responds,
        Chromium's navigation stays PROVISIONAL and the NEXT
        ``page.evaluate`` blocks until the browser gives the navigation
        up -- **763s** in probe A (the sync-API thread parks inside
        Playwright's event loop; faulthandler shows only greenlet frames,
        which is why the field wedge looked like "no stack").  Recovery
        (probe B): navigating to ``about:blank`` commits in 0.02s and the
        evaluate then returns in 0.0s.  So a failed goto must NOT hand a
        half-navigated page to the caller -- this is the same unbounded
        cost Phase 148/155 were eliminating, just entering through the
        caller's evaluate instead of goto itself.
        """
        remaining = deadline - time.monotonic()
        timeout_ms = int(max(1.0, min(self.timeout, remaining)) * 1000)
        try:
            page.goto(url, wait_until="commit", timeout=timeout_ms)
        except Exception:
            # Recover BEFORE returning (see docstring).  Phase-141
            # compatibility: under wait_until="commit" a raised goto means
            # the target document never committed, so its scripts never
            # ran and there are no NEW sink hits to collect; hits from the
            # previous probe's document were already read unconditionally
            # at the end of that probe iteration (analyze reads
            # window.__xss_dom_hits after EVERY probe, including failed
            # ones).  Residual risk, accepted and bounded: a commit that
            # lands in the microseconds between the timeout raising and
            # this navigation would be discarded -- under the old code
            # that same page's evaluate did not run for 763s either, so
            # the recovery never converts a finding into a miss, it
            # converts a 763s stall into a 0.02s empty read.
            _recover_nav(page)

    #: Phase 320: a navigation/module sink the exploratory carriers can
    #: actually ride.  Kept tight on purpose -- a false "has" costs a wave
    #: (~10s), a false "has not" only misses pages whose sink lives in an
    #: externally loaded bundle (the same limit the sink hooks already have).
    _NAV_SINK_RE = re.compile(
        r"location\.(?:assign|replace)\s*\(|location\.href\s*=|"
        r"Object\.assign\(\s*location|import\s*\(")

    def _page_has_nav_sink(self, page) -> bool:
        """Does the rendered page's own markup contain a navigation/module
        sink?  One content() read per call; failures read as "no" (the safe
        direction -- the wave is skipped, not misfired)."""
        try:
            return bool(self._NAV_SINK_RE.search(page.content() or ""))
        except Exception:
            return False

    def _try_carriers(self, page, probe: dict, marker: str, numtok: str,
                      dialog_msgs: list, deadline: float,
                      shapes=None) -> tuple[bool, str]:
        """Replay ``probe``'s channel with executable carriers (Phase 226).

        Returns ``(executed, carrier_name)``.  ``executed`` is True only when
        a dialog carrying the numeric carrier token appeared while a carrier
        was in flight -- i.e. the PAGE's own code ran, because the
        instrumentation no longer fires dialogs of its own.  Absence of a
        dialog is a measured "not observed", never "impossible": the caller
        reports that as delivery evidence at a graded severity, not as an
        execution claim.

        Each carrier rides the SAME channel as the wave-0 probe (hash/query/
        cookie/referer/window.name/postMessage) so the replay differs from
        the original in exactly one variable: the payload shape.
        """
        kind = probe["kind"]
        for name, tpl in (shapes or _CARRIER_SHAPES):
            carrier = tpl % int(numtok)
            if time.monotonic() > deadline:
                return False, ""
            start = len(dialog_msgs)
            try:
                if kind == "goto":
                    # Raw replacement (not quote()): the carrier must arrive
                    # the way an attacker's link would.  Query channels
                    # decode via URLSearchParams; fragment channels are
                    # percent-encoded by the browser itself, and that is
                    # the measured reality the verdict is allowed to see.
                    target = probe["url"].replace(marker, carrier)
                    # Phase 226 (measured on pos-dom-06): when only the
                    # FRAGMENT differs from the current URL, goto performs a
                    # same-document navigation -- the page's load-time code
                    # does NOT run again, so a `setTimeout(location.hash...)`
                    # page never sees the carrier and measures as not-fired
                    # although it is trivially exploitable.  Hop through
                    # about:blank when the non-fragment parts match, so the
                    # carrier always arrives with a full document load.
                    try:
                        same_doc = (page.url.split("#", 1)[0]
                                    == target.split("#", 1)[0])
                    except Exception:
                        same_doc = False
                    if same_doc:
                        self._bounded_goto(page, "about:blank", deadline)
                    self._bounded_goto(page, target, deadline)
                    page.wait_for_timeout(getattr(self, "_settle_ms", _DOM_SETTLE_MS))
                elif kind == "cookie":
                    page.context.add_cookies(
                        [{"name": "__xss__", "value": carrier,
                          "url": probe["origin"]}])
                    self._bounded_goto(page, probe["url"], deadline)
                    page.wait_for_timeout(getattr(self, "_settle_ms", _DOM_SETTLE_MS))
                elif kind == "referer":
                    hdrs = dict(self.auth_headers)
                    hdrs["Referer"] = probe["referer_value"].replace(marker, carrier)
                    page.context.set_extra_http_headers(hdrs)
                    try:
                        self._bounded_goto(page, probe["url"], deadline)
                        page.wait_for_timeout(getattr(self, "_settle_ms", _DOM_SETTLE_MS))
                    finally:
                        page.context.set_extra_http_headers(
                            dict(self.auth_headers))
                elif kind == "window_name":
                    self._bounded_goto(page, probe.get("origin")
                                       or probe["url"], deadline)
                    page.evaluate("window.__xss_dom_harness = 1;")
                    try:
                        page.evaluate("window.name = %s;" % json.dumps(carrier))
                    finally:
                        page.evaluate("window.__xss_dom_harness = 0;")
                    self._bounded_goto(page, probe["url"], deadline)
                    page.wait_for_timeout(getattr(self, "_settle_ms", _DOM_SETTLE_MS))
                elif kind == "postmsg":
                    # Fresh document (state from wave 0 is not reused), then
                    # re-dispatch every handler recorded by the init script
                    # with the carrier as the message data.  Origins are the
                    # same attacker-reachable pair the harness uses; the
                    # dispatching flag makes hits caused by this dispatch
                    # attributable to postMessage rather than to whichever
                    # probe happened to be running.
                    self._bounded_goto(page, probe["url"], deadline)
                    page.wait_for_timeout(200)
                    page.evaluate(
                        """(cm) => {
                             var O = ["https://attacker.example", "null"];
                             (window.__xss_dom_pm || []).forEach(function(h){
                               O.forEach(function(o){
                                 try {
                                   window.__xss_pm_dispatching = 1;
                                   h({data: cm, origin: o, source: null,
                                      isTrusted: true});
                                 } catch(e) {}
                                 finally { window.__xss_pm_dispatching = 0; }
                               });
                             });
                           }""", carrier)
                    page.wait_for_timeout(getattr(self, "_settle_ms", _DOM_SETTLE_MS))
                else:
                    return False, ""
            except Exception:
                _log.debug("dom: carrier %r skipped for %r probe",
                           name, kind, exc_info=True)
                continue
            if any(numtok in (m or "") for m in dialog_msgs[start:]):
                return True, name
        return False, ""

    def analyze(self, url: str, marker: str | None = None,
                dialog_token: str | None = None,
                click_selector: str | list | None = None,
                url_probes: bool = True,
                page_text: str | None = None) -> list:
        """Render ``url`` in the instrumented browser and report sink hits.

        ``dialog_token`` (Phase 194, stored-XSS closure): when set, a
        dialog whose message carries it counts as a hit -- the marker was
        embedded in the STORED PAYLOAD's own code, so ``alert('token')``
        firing proves the payload executed even when it flows through no
        instrumented sink (a pure ``<script>alert(...)</script>`` stored
        payload was invisible to the sink hooks).  This channel is for
        callers whose marker rides inside injected code ONLY: for URL
        source probes a page simply displaying the marker
        (``alert(location.hash)``) is not XSS, and claiming it would be an
        over-claim -- hence opt-in, never on by default.

        ``url_probes`` (Phase 283): set False when the CALLER already put the
        marker into the page (stored-XSS verification).  The engine then makes
        one plain navigation instead of pushing the marker into every URL
        source, so a hit can only have come from the page's own data -- the
        stored payload -- rather than from a reflected URL parameter.
        """
        if not self.available():
            return []
        # Phase 320: the caller's first-response text -- the exploratory
        # wave's keyword gate reads THIS, not the live page, because
        # navigation sinks navigate the live document away mid-analysis
        # (measured on XSSMaze navsink-3: the gate read the post-navigation
        # 404 and skipped the wave that would have proven the sink).
        self._caller_page_text = page_text
        # Phase 353 adaptive budget: sync fixtures settle at 300ms, anything
        # with async code keeps 700ms; the exploratory carrier wave only
        # replays shapes the page can actually execute.
        self._settle_ms = dom_settle_ms(page_text or "")
        self._exploratory_shapes = carrier_shapes(page_text or "")
        if os.environ.get("XSS_DOM_TRACE") == "1":
            print(f"[dom] settle={self._settle_ms} shapes="
                  f"{[s[0] for s in (self._exploratory_shapes or _CARRIER_SHAPES)]}",
                  file=sys.stderr)
        # A/B switch for the second budget pass: XSS_DOM_BUDGET=0 (or the
        # umbrella XSS_BUDGET_V2=0) restores the 700ms settle and the full
        # six-carrier exploratory wave.
        if (os.environ.get("XSS_DOM_BUDGET", "1") == "0"
                or os.environ.get("XSS_BUDGET_V2", "1") == "0"):
            self._settle_ms = _DOM_SETTLE_MS
            self._exploratory_shapes = None
        marker = marker or (_stem_marker("xssentinel_dom_") + secrets.token_hex(4))
        # Phase 352: no attacker-controlled SOURCE read on this page means no
        # URL-delivered DOM taint is possible -- skip the browser instead of
        # paying ~1-6s to prove it has nothing to deliver into.
        if (url_probes and page_text
                and os.environ.get("XSS_DOM_SOURCE_GATE", "1") != "0"):
            try:
                if not self._probes(url, marker):
                    return []
            except Exception as exc:
                # Fail open: an indecisive source gate must not suppress the
                # browser -- but say so instead of swallowing silently (the
                # silent form is what test_silent_except_ratchet exists for).
                _log.debug("dom: source gate probe failed (%s); running "
                           "full browser", exc)
        # Phase 226: the decimal token carrier dialogs carry (see
        # _carrier_token).  Dialogs are attributed by EITHER token: the
        # string marker (a page alerting the value it received) or the
        # numeric carrier token (a carrier actually executing).
        numtok = _carrier_token(marker)
        findings: list = []
        seen: set = set()
        try:
            browser = get_shared_browser()
            # Phase 150: create the page carrying the authenticated
            # session.  extra_http_headers applies to every request the
            # page makes (document + XHR), which is how SPAs authenticate
            # API calls.  Domain-less auth cookies are pinned to the scan
            # URL's origin (Playwright requires url or domain+path).
            page = browser.new_page(
                extra_http_headers=self.auth_headers or None)
            if self.auth_local_storage:
                try:
                    import json as _json
                    from urllib.parse import urlparse as _up
                    origin = "{0.scheme}://{0.netloc}".format(_up(url))
                    pairs = "; ".join(
                        "try { window.localStorage.setItem(%s, %s); "
                        "} catch (e) {}"
                        % (_json.dumps(k), _json.dumps(v))
                        for k, v in self.auth_local_storage.items())
                    page.add_init_script(
                        "if (location.origin === %s) { %s }"
                        % (_json.dumps(origin), pairs))
                except Exception:
                    _log.debug("dom: auth localStorage seed failed (url=%s)",
                               url, exc_info=True)
            if self.auth_cookies:
                try:
                    page.context.add_cookies(
                        _auth_cookie_dicts(self.auth_cookies, url))
                except Exception:
                    _log.debug("dom: auth cookie apply failed (url=%s)",
                               url, exc_info=True)
            try:
                page.add_init_script(_init_script(marker))
                # Phase 194: record dialog messages while still dismissing
                # them (unhandled dialogs would stall the page).
                dialog_msgs: list[str] = []

                def _on_dialog(d):
                    try:
                        dialog_msgs.append(d.message)
                    except Exception:
                        pass
                    d.dismiss()

                page.on("dialog", _on_dialog)
                # Phase 147: bound the total cost of probing this url (see
                # _DOM_PROBE_BUDGET_S).  Findings are collected per probe, so
                # stopping early keeps everything already confirmed.
                deadline = time.monotonic() + _DOM_PROBE_BUDGET_S
                # Phase 226: dialog watermark for per-probe attribution, and
                # the carrier-wave counter (see _DOM_CARRIER_WAVE_MAX); the
                # PM carrier wave runs at most once per analyze() call.
                carrier_waves = 0
                pm_wave_done = False
                # Phase 282: a view that renders its stored value only
                # AFTER an interaction (a product-details dialog, a drawer,
                # an accordion row).  The click runs once, right after the
                # first navigation, so later probes observe the open state.
                clicked = False
                # Phase 283: the caller already put the marker in the page
                # (stored verification) -- do not ALSO push it into every URL
                # source.  Sharing one token with _probes() meant a view page
                # reflecting location.hash or a query parameter delivered that
                # token to a sink and the hit was attributed to the STORED
                # payload.  Measured on Juice Shop's API-only XSS: replaying
                # the finding's own payload showed the token never reaching
                # the page at all.  One plain navigation plus the interaction
                # dispatch is all a stored verification needs.
                if url_probes:
                    probes = self._probes(url, marker)
                else:
                    probes = [{"kind": "goto", "url": url,
                               "source": "stored_view"}]
                consumed_hits = 0   # Phase 317: sessionStorage slice cursor
                _exploratory_done = False   # Phase 319: one exploratory wave max
                if os.environ.get("XSS_DOM_TRACE") == "1":
                    print(f"[dom] probes={len(probes)} "
                          f"{[p.get('source') for p in probes]}",
                          file=sys.stderr)
                for probe in probes:
                    if time.monotonic() > deadline:
                        _log.debug(
                            "dom: probe budget %.0fs spent for %s -- stopping "
                            "with %d finding(s)",
                            _DOM_PROBE_BUDGET_S, url, len(findings))
                        break
                    dlg_start = len(dialog_msgs)
                    try:
                        if probe["kind"] == "goto":
                            # Phase 141: wait_until="load" (the old default)
                            # waits for every subresource.  A real page pulls
                            # CDN fonts and trackers, so on a slow or filtered
                            # network the navigation times out and the outer
                            # ``except: continue`` discards the probe WITHOUT
                            # ever reading the sink log -- the DOM engine looks
                            # like it found nothing while it never actually
                            # looked.  A navigation error must not skip the hit
                            # log either: the sink can fire before a late
                            # subresource trips the timeout.
                            # Phase 155: the wait is now "commit" (see
                            # _bounded_goto) -- even domcontentloaded can be
                            # blocked indefinitely by one third-party script.
                            self._bounded_goto(page, probe["url"], deadline)
                            # Let the route render (see _DOM_SETTLE_MS).
                            page.wait_for_timeout(getattr(self, "_settle_ms", _DOM_SETTLE_MS))
                            if click_selector and not clicked:
                                clicked = True
                                # Phase 284: a LIST of selectors is clicked
                                # IN ORDER.  Paginated views need this: a
                                # stored row that is not on the first page is
                                # invisible, and "Next page" must be clicked
                                # N times to reach it (measured on Juice
                                # Shop's admin feedback table, 10 rows/page).
                                selectors = (click_selector
                                             if isinstance(click_selector, list)
                                             else [click_selector])
                                for sel in selectors:
                                    try:
                                        # Phase 282: click the FIRST match.  A
                                        # selector like `mat-card` matches
                                        # every result card, and Playwright's
                                        # strict mode then refuses the click
                                        # outright -- the view never opens and
                                        # the stored value is never rendered.
                                        # Measured on Juice Shop's search page
                                        # (15 cards).
                                        page.locator(sel).first.click(
                                            timeout=5000)
                                        page.wait_for_timeout(getattr(self, "_settle_ms", _DOM_SETTLE_MS))
                                    except Exception:
                                        # Phase 284: a click that cannot be
                                        # performed (a consent overlay makes
                                        # Playwright's actionability check
                                        # time out -- measured on the search
                                        # page, #5, and on the admin feedback
                                        # table, #7) is reported and the
                                        # remaining selectors are skipped.
                                        # Deliberately NOT fallen back to
                                        # dispatch_event: that would make the
                                        # click "succeed" without the app
                                        # ever seeing the interaction, and a
                                        # silent fake success is worse than a
                                        # visible miss.
                                        _log.debug("dom: view click %r failed",
                                                   sel)
                                        break
                        elif probe["kind"] == "cookie":
                            page.context.add_cookies(
                                [{"name": "__xss__", "value": marker,
                                  "url": probe["origin"]}])
                            self._bounded_goto(page, probe["url"], deadline)
                            page.wait_for_timeout(getattr(self, "_settle_ms", _DOM_SETTLE_MS))
                        elif probe["kind"] == "postmsg":
                            self._bounded_goto(page, probe["url"], deadline)
                            page.wait_for_timeout(400)
                        elif probe["kind"] == "referer":
                            # Inject a forged Referer header on the navigation
                            # so ``document.referrer`` picks up the marker.
                            # Phase 150: set_extra_http_headers REPLACES the
                            # whole dict -- resetting to {} would silently
                            # strip the authenticated session's headers from
                            # every later probe, so always merge with them.
                            try:
                                hdrs = dict(self.auth_headers)
                                hdrs["Referer"] = probe["referer_value"]
                                page.context.set_extra_http_headers(hdrs)
                            except Exception:
                                pass
                            self._bounded_goto(page, probe["url"], deadline)
                            page.wait_for_timeout(getattr(self, "_settle_ms", _DOM_SETTLE_MS))
                            try:
                                page.context.set_extra_http_headers(
                                    dict(self.auth_headers))
                            except Exception:
                                pass
                        elif probe["kind"] == "window_name":
                            # window.name persists across navigations within
                            # the same tab.  Set it via an intermediate page
                            # on the target origin, then navigate to the URL.
                            #
                            # Phase 162: this read ``probe["origin"]``
                            # unconditionally, but _probes() builds the
                            # window_name probe WITHOUT that key, so it raised
                            # KeyError, the surrounding ``except Exception:
                            # continue`` swallowed it, and the probe never
                            # navigated once.  Measured on a page whose only
                            # sink is ``innerHTML = window.name``: zero
                            # navigations, no finding -- a whole advertised
                            # probe kind that had never run.  ``.get`` keeps a
                            # future probe shape from costing a silent skip.
                            self._bounded_goto(page, probe.get("origin")
                                               or probe["url"], deadline)
                            try:
                                # Phase 162: the eval hook must not treat the
                                # marker WE inject here as a page-initiated
                                # eval -- it did, and two SAFE cases scored as
                                # "DOM XSS CONFIRMED" (diagnosed from the
                                # finding's payload field, which was this very
                                # source string).
                                #
                                # The flag has to be raised in its OWN
                                # evaluation: the hook runs when eval is
                                # CALLED, i.e. before the evaluated body
                                # executes, so setting it inside the same
                                # expression is too late.  Cleared right after,
                                # before the reload, so the page's own eval of
                                # window.name is still detected.
                                page.evaluate("window.__xss_dom_harness = 1;")
                                try:
                                    page.evaluate("window.name = %s;"
                                                  % json.dumps(marker))
                                finally:
                                    page.evaluate(
                                        "window.__xss_dom_harness = 0;")
                                self._bounded_goto(page, probe["url"],
                                                   deadline)
                                page.wait_for_timeout(getattr(self, "_settle_ms", _DOM_SETTLE_MS))
                            except Exception:
                                continue
                    except Exception:
                        # Phase 162: a probe that raises is skipped, which is
                        # right (one bad probe must not kill the scan) but was
                        # INVISIBLE -- that is exactly how the window_name
                        # KeyError above went unnoticed for so long.  Log it.
                        _log.debug("dom: probe %r skipped for %s",
                                   probe.get("kind"), url, exc_info=True)
                        continue
                    # Phase 193: synthetic interaction dispatch.  Reflected
                    # requires-interaction handlers (onpointerdown/onclick/...)
                    # are live attributes the moment the page renders; the
                    # only missing ingredient is the interaction.  Dispatch
                    # the bounded event set on marker-bearing elements, then
                    # re-read the sink log -- hits carry via='interaction'.
                    # Phase 193 (measured, the hard way): the dispatch JS
                    # itself CONTAINS the marker (the NEEDLE line), so the
                    # eval hook would record the dispatch source as a
                    # page-initiated eval on EVERY page -- a dozen strict-gate
                    # FPs.  Raise the Phase-162 harness flag around it, same
                    # contract as the window_name probe below.
                    try:
                        page.evaluate("window.__xss_dom_harness = 1;")
                        try:
                            page.evaluate(interaction_dispatch_js(marker))
                            page.wait_for_timeout(200)
                        finally:
                            page.evaluate("window.__xss_dom_harness = 0;")
                    except Exception:
                        pass
                    try:
                        # Phase 317: sessionStorage mirrors hits across the
                        # navigations that navigation sinks themselves cause;
                        # slice by what this analyze call already consumed so
                        # a hit lands on the probe that produced it, never on
                        # a later one.
                        _all_hits = page.evaluate(
                            "(function(){ try { var s = JSON.parse("
                            "sessionStorage.getItem('__xss_dom_hits')||'[]');"
                            " if (s.length) return s; } catch(e){}"
                            " return window.__xss_dom_hits || []; })()")
                        hits = _all_hits[consumed_hits:]
                        consumed_hits = len(_all_hits)
                    except Exception:
                        hits = []
                    # Phase 194: the dialog channel as a FALLBACK -- when no
                    # instrumented sink saw the marker but a dialog carried
                    # the stored payload's token, the payload executed.
                    # Fallback-only: sink hits name the specific sink and
                    # are the stronger, more specific evidence.
                    if not hits and dialog_token:
                        _tok = [m for m in dialog_msgs
                                if dialog_token in (m or "")]
                        if _tok:
                            hits.append({"sink": "dialog",
                                         "snippet": _tok[0][:200],
                                         "via": "dialog"})
                    # Phase 226: execution tier.  A dialog carrying either
                    # token that fired during THIS probe's slice means the
                    # page's own code ran it (the instrumentation no longer
                    # alerts).  Otherwise the channel is replayed with
                    # executable carriers -- and only a dialog fired by the
                    # page during that replay earns "browser-executed".
                    executed = any(
                        marker in (m or "") or numtok in (m or "")
                        for m in dialog_msgs[dlg_start:])
                    carrier_used = ""
                    # Phase 226: hits caused by the init script's own
                    # postMessage delivery carry via='postmsg' -- they are
                    # postMessage evidence no matter which probe's document
                    # they landed on (the dispatch fires on EVERY document
                    # load, which used to misattribute them to whatever
                    # source probe was running).  One PM carrier wave per
                    # analyze() call answers for all of them.
                    pm_hits = [h for h in hits if h.get("via") == "postmsg"]
                    other_hits = [h for h in hits if h.get("via") != "postmsg"]
                    pm_executed, pm_carrier_used = False, ""
                    if (pm_hits and not pm_wave_done and not executed
                            and carrier_waves < _DOM_CARRIER_WAVE_MAX
                            and time.monotonic() <= deadline):
                        pm_wave_done = True
                        carrier_waves += 1
                        pm_executed, pm_carrier_used = self._try_carriers(
                            page, {"kind": "postmsg", "url": url,
                                   "source": "postMessage"},
                            marker, numtok, dialog_msgs, deadline)
                    if (other_hits and not executed
                            and not any(h.get("via") == "dialog"
                                        for h in other_hits)
                            and carrier_waves < _DOM_CARRIER_WAVE_MAX
                            and time.monotonic() <= deadline):
                        carrier_waves += 1
                        executed, carrier_used = self._try_carriers(
                            page, probe, marker, numtok, dialog_msgs, deadline)
                    elif (not other_hits and not pm_hits and not executed
                          and probe.get("param")
                          and probe["param"] != "__xss__"
                          and not _exploratory_done
                          and carrier_waves < _DOM_CARRIER_WAVE_MAX
                          and time.monotonic() <= deadline):
                        # Phase 319: the EXPLORATORY wave.  Navigation and
                        # module sinks (location.assign, import()) fire the
                        # moment the value arrives and kill their own
                        # document -- no hook can record a hit, so the
                        # Phase 226 gate above (wave only on a hit) can
                        # never pay for them.  On a real-param probe with
                        # NOTHING recorded, replay the channel once with
                        # the executable carriers: a dialog carrying the
                        # numeric token proves the page's own code ran it;
                        # silence stays the same measured "not observed"
                        # as everywhere else.  One per analyze(), inside
                        # the existing wave cap.  The generic __xss__ probe
                        # is excluded: pages read their own parameter
                        # names, and the wave must ride the name the page
                        # actually reads (measured: spending the wave on
                        # __xss__ missed navsink-3's `query` entirely).
                        #
                        # Phase 320 NOTE: a keyword gate (pay only when the
                        # page text matches location.assign/import(/...) was
                        # MEASURED and REVERTED the same day -- it cut the
                        # async quick slice 886s -> 310s but cost pos-dom-04
                        # its TP: the page's sink is document.write, whose
                        # hash-delivered payload the carriers execute
                        # through a hook that fires with no nav keyword in
                        # the page text.  The refined design (keyword set =
                        # the UNION of all executing sinks, or a
                        # static-layer sink flag threaded from the caller)
                        # needs its own matrix-verified round; recall is
                        # not traded for wall clock.
                        _exploratory_done = True
                        carrier_waves += 1
                        executed, carrier_used = self._try_carriers(
                            page, probe, marker, numtok, dialog_msgs, deadline,
                            shapes=self._exploratory_shapes)
                        if executed:
                            findings.append({
                                "type": "dom_dynamic",
                                "sink": "exploratory-carrier",
                                "source": probe["source"],
                                "param": probe.get("param"),
                                "snippet": "",
                                "confidence": "high",
                                "executed": True,
                                "carrier": carrier_used,
                                "detail": (
                                    "DOM XSS CONFIRMED in real browser: the "
                                    "page routed the query value into a sink "
                                    "that no hook can observe (navigation or "
                                    f"module load) and its own handler fired "
                                    f"alert(marker) (carrier: {carrier_used})."),
                            })
                    elif any(h.get("via") == "dialog" for h in hits):
                        # Stored-payload token channel: the dialog IS the
                        # execution (Phase 194), no replay needed.
                        executed = True
                    for h in hits:
                        sink = h.get("sink")
                        _pm = h.get("via") == "postmsg"
                        src = "postMessage" if _pm else probe["source"]
                        key = (sink, src)
                        if key in seen:
                            continue
                        seen.add(key)
                        _exec = bool(executed
                                     or (_pm and pm_executed)
                                     or h.get("via") == "dialog")
                        _carrier = (pm_carrier_used if _pm else carrier_used) \
                            if _exec else ""
                        if _exec:
                            detail = (
                                f"DOM XSS CONFIRMED in real browser: "
                                f"attacker-controlled source "
                                f"'{src}' reached executable "
                                f"sink '{sink}' and the page's own handler "
                                f"fired alert(marker)"
                                + (f" (carrier: {_carrier})"
                                   if _carrier else "") + ".")
                        else:
                            # Plain reachability: the marker arrived but no
                            # execution was observed for any carrier shape.
                            # Report as delivery evidence; the grading in
                            # scanner_layers turns this into a low-severity
                            # browser-refuted finding, NEVER a high claim
                            # (Phase 226; measured on range6's safe twin,
                            # where the old wording claimed "marker executed"
                            # for inert text).
                            detail = (
                                f"Attacker-controlled source "
                                f"'{src}' reached sink "
                                f"'{sink}', but no execution was observed "
                                f"in this browser (carrier shapes tried: "
                                f"{', '.join(name for name, _ in _CARRIER_SHAPES)}). "
                                f"Delivery evidence only -- "
                                f"not proof of absence.")
                        findings.append({
                            "type": "dom_dynamic",
                            "sink": sink,
                            "source": src,
                            # Phase 213: the delivered key (``q`` / ``q@hash``
                            # / ``__xss__``), or None when the probe had no
                            # key position (raw fragment, pathname, cookie...).
                            # PM-attributed hits have no key position either.
                            "param": None if _pm else probe.get("param"),
                            "snippet": h.get("snippet", ""),
                            "confidence": "high" if _exec else "medium",
                            # Phase 226: the tier the wrappers grade by.
                            "executed": _exec,
                            "carrier": _carrier,
                            "detail": detail,
                        })
                        if src == "postMessage":
                            findings[-1]["detail"] += (
                                " Message delivered with an ATTACKER origin "
                                "(https://attacker.example / sandboxed null) "
                                "and still reached the sink, so origin "
                                "validation is absent or ineffective.")
                        if h.get("via") == "interaction":
                            findings[-1]["detail"] += (
                                " Sink fired after synthetic interaction "
                                "events were dispatched on the injected "
                                "element (requires-interaction handler).")
            finally:
                # Pages are disposable; the shared browser is NOT closed.
                try:
                    page.close()
                except Exception:
                    pass
        except Exception as e:
            # Phase 224: this used to be a bare `return []`, which made
            # "the browser could not run at all" (stale shared instance,
            # failed launch, host pressure) indistinguishable from "the
            # page is clean" -- the exact shape that hid the range5
            # live-pair failure as `all findings: []` for a whole 13h
            # suite run.  A whole capability being unavailable is not a
            # best-effort detail: warn with the reason.
            _log.warning("dom: browser analysis failed for %s (%s: %s) -- "
                         "dynamic DOM confirmation unavailable for this "
                         "call", url, type(e).__name__, e, exc_info=True)
            return []
        return findings
