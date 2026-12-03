# -*- coding: utf-8 -*-
"""Phase 409: async headless replay must inherit the live, URL-scoped jar.

Measured defect: a target Set-Cookie on /bootstrap authenticated the async
HTTP crawl, but the browser replay received only operator/auth_cookies and
hit the login wall.  Sync reads its live requests jar and executes the same
finding.  The fix does NOT change aiohttp session lifetime: it exposes the
current scan_target jar and filters it for the finding URL before replay.
"""
from __future__ import annotations

import ast
import json
import sys
from http.cookies import SimpleCookie
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_ROOT))

from xssentinel.core.async_scanner import AsyncScanner  # noqa: E402

_BEFORE = (_ROOT / "benchmark" / "results" /
           "phase409_cookie_ab_localhost_before_20261125.json")
_AFTER = (_ROOT / "benchmark" / "results" /
          "phase409_cookie_ab_localhost_after_20261201.json")
_IP = (_ROOT / "benchmark" / "results" /
       "phase409_cookie_ab_ip_20261125.json")
_VERIFY = _ROOT / "xssentinel" / "core" / "async_scanner_verify.py"
_SCANNER = _ROOT / "xssentinel" / "core" / "async_scanner.py"


class _Jar:
    def __init__(self):
        self.calls = []

    def filter_cookies(self, url):
        self.calls.append(url)
        cookie = SimpleCookie()
        cookie["scan_session"] = "from-target"
        cookie["operator"] = "live-overrides-stale"
        return cookie


def _scanner():
    scanner = AsyncScanner(cookies={"operator": "stale"},
                           auth_cookies=[{"name": "auth", "value": "snapshot"}])
    scanner._active_cookie_jar = _Jar()
    return scanner


def test_live_jar_is_filtered_for_finding_url_and_merged():
    scanner = _scanner()
    cookies = scanner._verify_cookies("http://target.test/protected")
    assert scanner._active_cookie_jar.calls == ["http://target.test/protected"]
    assert cookies == {"operator": "live-overrides-stale",
                       "auth": "snapshot", "scan_session": "from-target"}


def test_jar_failure_keeps_operator_and_auth_cookies():
    scanner = _scanner()

    class Broken:
        def filter_cookies(self, _url):
            raise RuntimeError("jar closed")

    scanner._active_cookie_jar = Broken()
    assert scanner._verify_cookies("http://target.test/protected") == {
        "operator": "stale", "auth": "snapshot"}


def test_no_active_jar_keeps_previous_contract():
    scanner = AsyncScanner(cookies={"operator": "stale"},
                           auth_cookies=[{"name": "auth", "value": "snapshot"}])
    assert scanner._verify_cookies("http://target.test/protected") == {
        "operator": "stale", "auth": "snapshot"}


def test_replay_call_passes_finding_url_to_cookie_filter():
    source = _VERIFY.read_text(encoding="utf-8")
    assert "cookies=self._verify_cookies(url)" in source
    tree = ast.parse(source)
    fn = next(node for node in ast.walk(tree)
              if isinstance(node, ast.FunctionDef)
              and node.name == "_verify_cookies")
    segment = ast.get_source_segment(source, fn) or ""
    assert "filter_cookies(url)" in segment
    assert "_active_cookie_jar" in segment


def test_active_jar_is_installed_and_cleared_around_scan_target_session():
    source = _SCANNER.read_text(encoding="utf-8")
    # Phase 410: the assignment must go through getattr -- a hard
    # ``session.cookie_jar`` kills every scan whose session stand-in has no
    # jar (measured: test_async_budget 5 failures, hidden_param_mining 3).
    jar_assign = 'self._active_cookie_jar = getattr(session, "cookie_jar", None)'
    assert jar_assign in source
    assert "self._active_cookie_jar = None" in source
    # The assignment must be inside the real ClientSession block, and the
    # clearing assignment must be in a finally, not a success-only tail.
    tree = ast.parse(source)
    raw = next(node for node in ast.walk(tree)
               if isinstance(node, ast.AsyncFunctionDef)
               and node.name == "_scan_raw")
    segment = ast.get_source_segment(source, raw) or ""
    assert segment.index(jar_assign) < \
        segment.index("async with session.request")
    assert "finally:" in segment
    assert segment.rfind("self._active_cookie_jar = None") > \
        segment.rfind("finally:")


def _artifact(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _arms(artifact):
    return {arm["arm"]: arm for arm in artifact["arms"]}


def test_before_artifact_pins_the_real_async_replay_gap():
    art = _artifact(_BEFORE)
    arms = _arms(art)
    assert art["controls"]["browser_oracle_valid"] is True
    assert art["controls"]["engine_controls_valid"] is True
    sync = arms["sync:bootstrap_vulnerable"]["summary"]
    asynchronous = arms["async:bootstrap_vulnerable"]["summary"]
    assert sync["http_detected"] is True and sync["browser_executed"] is True
    assert asynchronous["http_detected"] is True
    assert asynchronous["browser_executed"] is False
    assert asynchronous["browser_refuted"] is True
    assert arms["async:bootstrap_vulnerable"]["headless_cookie_names"] == [[]]
    assert arms["sync:bootstrap_vulnerable"]["headless_cookie_names"] == [["sid"]]


def test_ip_artifact_records_aiohttp_ip_cookie_rejection_not_product_fix():
    art = _artifact(_IP)
    arms = _arms(art)
    assert arms["sync:bootstrap_vulnerable"]["summary"]["browser_executed"] is True
    assert arms["async:bootstrap_vulnerable"]["summary"]["http_detected"] is False
    assert all(not event["cookie_present"]
               for event in arms["async:bootstrap_vulnerable"]["events"]
               if event["path"] == "/protected")


def test_after_artifact_pins_async_replay_parity():
    """Same host as the before artifact: the fix must close the exact gap.

    Named ``after_artifact`` on purpose -- ``dev/phase409_mutations.py`` filters
    this test out (``-k "not after_artifact"``), because a static artifact
    cannot turn red when product code is mutated.
    """
    art = _artifact(_AFTER)
    arms = _arms(art)
    assert art["controls"]["browser_oracle_valid"] is True
    assert art["controls"]["engine_controls_valid"] is True
    for engine in ("sync", "async"):
        summary = arms[f"{engine}:bootstrap_vulnerable"]["summary"]
        assert summary["http_detected"] is True
        assert summary["browser_executed"] is True
        assert summary["browser_refuted"] is False
        assert [finding["evidence_class"] for finding in summary["findings"]] == [
            "browser-executed"]
        assert arms[f"{engine}:bootstrap_vulnerable"]["headless_cookie_names"] == [
            ["sid"]]
    # The fix must not widen the surface: controls keep their before verdicts.
    for engine in ("sync", "async"):
        assert arms[f"{engine}:bootstrap_safe"]["summary"]["http_detected"] is False
        assert arms[f"{engine}:anonymous"]["summary"]["http_detected"] is False
        assert arms[f"{engine}:explicit_cookie"]["summary"]["browser_executed"] is True
        assert arms[f"{engine}:form_login"]["summary"]["browser_executed"] is True
