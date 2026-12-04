# -*- coding: utf-8 -*-
"""Phase T1: the MCP TOFU authorization boundary under concurrency.

Recorded defect (2026-12-04 independent evaluation): the stdio transport
submits every ``tools/call`` to a 2-worker thread pool.  Two frames arriving
together both passed ``_scope_denial`` while ``_scope_pins`` was still empty;
by the time the first call succeeded and pinned its origin, the second call
had already sent attack payloads.  Serial calls were fine, which is exactly
why a sequential test could never catch it.

The fix makes check-and-admit atomic: ``_scope_reserve`` claims the origin
under the scope lock, ``_scope_release`` gives it back on every exit path,
and ``_pin_scope`` commits it on success.  These tests assert BOTH the unit
contract (one and only one origin may be reserved) and the end-to-end wire
fact (the refused target received zero requests).
"""
from __future__ import annotations

import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from xssentinel.api import mcp_server as m  # noqa: E402

PAGE = b"<html><body><p>static page</p></body></html>"
_SCAN_ARGS = {"max_payloads": 1, "timeout": 5, "max_seconds": 30}


class _Target:
    """Counting loopback server; the hit list is the wire-level ground truth."""

    def __init__(self):
        self._hits: list = []
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                with outer._lock:
                    outer._hits.append(self.path)
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(PAGE)))
                self.end_headers()
                self.wfile.write(PAGE)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever,
                                        daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/"

    def hit_count(self) -> int:
        with self._lock:
            return len(self._hits)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


def _call(url: str):
    arguments = dict(_SCAN_ARGS)
    arguments["url"] = url
    params = {"name": "xssentinel_scan", "arguments": arguments,
              "_meta": {m._META_VERSION_KEY: "2026-07-28"}}
    resp = m.dispatch_message({"jsonrpc": "2.0", "id": 1,
                               "method": "tools/call", "params": params})
    assert resp is not None, "cancelled call must not answer"
    return resp["result"]


def _concurrent_calls(urls: list[str]) -> list[dict]:
    """Release all threads at the SAME instant -- a sequential loop would
    let the first call pin before the second one even reaches the gate."""
    barrier = threading.Barrier(len(urls))
    out: list[dict | None] = [None] * len(urls)

    def worker(i: int, url: str):
        barrier.wait(timeout=10)
        out[i] = _call(url)

    threads = [threading.Thread(target=worker, args=(i, url))
               for i, url in enumerate(urls)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=90)
    assert all(t.is_alive() is False for t in threads), "a call hung"
    return [r for r in out if r is not None]


# ---------------------------------------------------------------------------
# Unit level: the atomic decision itself
# ---------------------------------------------------------------------------
def test_two_different_origins_cannot_both_be_reserved():
    m.configure_scope()
    barrier = threading.Barrier(2)
    results: list[tuple] = [(), ()]

    def worker(i: int, url: str):
        barrier.wait(timeout=10)
        results[i] = m._scope_reserve(url)

    threads = [threading.Thread(target=worker, args=(0, "http://127.0.0.1:1/")),
               threading.Thread(target=worker, args=(1, "http://127.0.0.2:1/"))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)
    assert all(t.is_alive() is False for t in threads)

    admitted = [r for r in results if r[0] is None]
    refused = [r for r in results if r[0] is not None]
    assert len(admitted) == 1, results
    assert len(refused) == 1, results
    assert admitted[0][1] is not None, "admitted call must hold a token"
    assert refused[0][1] is None, "refused call must hold no token"
    m._scope_release(admitted[0][1])
    assert m.scope_summary()["pinned"] == [], "no success, no pin"


def test_same_origin_concurrent_calls_all_get_a_reservation():
    """The reservation is per origin -- two calls to the SAME target must
    still be able to run in parallel (no accidental global serialisation)."""
    m.configure_scope()
    barrier = threading.Barrier(3)
    results: list[tuple] = [(), (), ()]

    def worker(i: int):
        barrier.wait(timeout=10)
        results[i] = m._scope_reserve("http://127.0.0.1:18999/")

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)
    assert all(r[0] is None and r[1] is not None for r in results), results
    for r in results:
        m._scope_release(r[1])
    assert m.scope_summary()["pinned"] == []


def test_failed_reservation_is_released_so_another_origin_can_claim():
    m.configure_scope()
    denial, token = m._scope_reserve("http://127.0.0.1:1/")
    assert denial is None and token is not None
    m._scope_release(token)
    denial2, token2 = m._scope_reserve("http://127.0.0.2:1/")
    assert denial2 is None, denial2
    assert token2 is not None
    m._scope_release(token2)


def test_denial_during_in_flight_window_names_the_claimed_origin():
    """A refusal must be actionable: 'pinned origin(s) ' with an empty list
    is a hint that tells the agent nothing about who owns the scope."""
    m.configure_scope()
    denial, token = m._scope_reserve("http://127.0.0.1:1/")
    assert denial is None
    denied = m._scope_decision("http://192.0.2.99/x")[0]
    assert denied is not None
    assert "origin claimed by the in-flight call(s)" in denied, denied
    assert "127.0.0.1:1" in denied, denied
    m._scope_release(token)


# ---------------------------------------------------------------------------
# End to end: the ORIGINAL defect, reproduced over the real dispatch path
# ---------------------------------------------------------------------------
def test_concurrent_tools_calls_admit_exactly_one_origin_with_zero_requests():
    a, b = _Target(), _Target()
    try:
        m.configure_scope()
        results = _concurrent_calls([a.url, b.url])
        assert len(results) == 2, results
        denied = [r for r in results if r.get("isError")]
        allowed = [r for r in results if not r.get("isError")]
        assert len(denied) == 1, [
            (r.get("isError"), (r.get("content") or [{}])[0].get("text", "")[:80])
            for r in results]
        assert len(allowed) == 1, results
        err = (denied[0].get("structuredContent") or {}).get("error") or {}
        assert err.get("code") == "scope_denied", err
        # The wire fact: the refused origin got NOTHING, pre-flight included.
        hits = (a.hit_count(), b.hit_count())
        admitted_index = results.index(allowed[0])
        assert hits[admitted_index] > 0, hits
        assert hits[1 - admitted_index] == 0, hits
    finally:
        a.stop()
        b.stop()


def test_concurrent_tools_calls_to_same_origin_both_run():
    a = _Target()
    try:
        m.configure_scope()
        results = _concurrent_calls([a.url, a.url])
        assert len(results) == 2
        assert all(not r.get("isError") for r in results), results
        assert a.hit_count() > 0
    finally:
        a.stop()


# ---------------------------------------------------------------------------
# Lock the definition: no second copy of the scope branching may reappear
# ---------------------------------------------------------------------------
def test_scope_branches_have_exactly_one_definition():
    import inspect
    src = inspect.getsource(m._scope_decision)
    assert '"open"' in src and '"allowlist"' in src
    # Both public entry points delegate; neither restates the policy.
    denial_src = inspect.getsource(m._scope_denial)
    reserve_src = inspect.getsource(m._scope_reserve)
    assert "_scope_decision(" in denial_src, denial_src
    assert "_scope_decision(" in reserve_src, reserve_src
    assert "reserve=True" in reserve_src, reserve_src
    call_src = inspect.getsource(m._tool_call)
    assert "_scope_reserve(" in call_src, "the dispatch path must reserve"
    assert call_src.count("_scope_release(") >= 3, "every exit path releases"
