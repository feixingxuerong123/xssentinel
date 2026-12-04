# -*- coding: utf-8 -*-
"""Phase T3: /dom in the dev target must be a REAL DOM-XSS positive.

Recorded defect (2026-12-04 independent evaluation): the fixture wrote
``innerHTML = location.hash.substring(1)`` with no decoding.  Chromium
percent-encodes '<' / '>' in location.hash, so the page received
``%3Cimg...%3E`` as text and never executed.  The scanner correctly reported
``dom_sink_reachability`` / browser-refuted -- the FIXTURE was broken, not
the engine.  The official benchmark fixture (benchmark/server.py,
``m_dom_hash_innerhtml``) already decodes; these tests keep both in sync.
"""
from __future__ import annotations

import inspect
import os
import sys
import threading
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import vuln_server as vs  # noqa: E402


def test_dom_fixture_decodes_the_fragment_before_the_sink():
    src = inspect.getsource(vs)
    page = vs.PAGES["/dom"]("probe")
    assert "decodeURIComponent" in page, page
    assert "location.hash" in page, page
    assert "innerHTML" in page, page
    # The raw, un-decoded form is what made this a false negative fixture.
    assert "innerHTML = p" in page
    assert "innerHTML = location.hash" not in page
    assert "decodeURIComponent" in src


def test_benchmark_fixture_uses_the_same_decoding_contract():
    from benchmark.server import m_dom_hash_innerhtml
    _, _, body = m_dom_hash_innerhtml("probe")
    assert "decodeURIComponent" in body, body
    assert "location.hash" in body and "innerHTML" in body


def test_dom_page_executes_a_decoded_fragment_under_real_browser():
    """End-to-end: a headless scan of /dom must get browser-confirmed
    DOM execution, not a low delivery-only hint.  Skipped when Playwright
    has no browser on this host (the fixture assertion above still runs)."""
    pytest = __import__("pytest")
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        pytest.skip("playwright not installed")
    server = ThreadingHTTPServer(("127.0.0.1", 0), vs.H)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    try:
        with sync_playwright() as pw:
            try:
                browser = pw.chromium.launch()
            except Exception as exc:                 # no browser binary
                pytest.skip(f"chromium unavailable: {exc}")
            page = browser.new_page()
            fired = []
            page.on("dialog", lambda d: (fired.append(d.message), d.dismiss()))
            payload = "%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E"
            page.goto(f"http://127.0.0.1:{port}/dom#{payload}")
            page.wait_for_timeout(500)
            browser.close()
        assert fired, "decoded fragment did not execute in the page"
    finally:
        server.shutdown()
        server.server_close()
