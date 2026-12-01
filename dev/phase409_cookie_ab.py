#!/usr/bin/env python3
"""Phase 409: measure scan-established cookie parity, without changing product code.

Isolated hypothesis: a cookie set by the TARGET during a scan reaches sync's
live requests jar and therefore sync headless replay, but async headless only
receives operator/auth_cookies snapshots.  The async main aiohttp session is
per scan_target (and shared by its crawl), not per request; this probe measures
that narrower replay boundary instead of repeating Phase 403's broad wording.

Arms (same payload/budget, serial):
  bootstrap -> /protected (vulnerable)       sync vs async
  bootstrap -> /safe (escaped twin)          sync vs async
  explicit operator cookie -> /protected     sync vs async (positive control)
  anonymous -> /protected                    sync vs async (negative control)
  form login snapshot -> /protected          sync vs async (documented auth path)

Controls: independent Chromium oracle for vulnerable/safe/anonymous/form-login,
plus both explicit-cookie engine arms.  Invalid controls ABORT without writing
a verdict.  Cookie VALUES and full headers are never recorded.
"""
from __future__ import annotations

import argparse
import asyncio
import html
import json
import os
import secrets
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ["NO_PROXY"] = "127.0.0.1,localhost,::1"
os.environ["no_proxy"] = "127.0.0.1,localhost,::1"

from xssentinel.core import verifier  # noqa: E402
from xssentinel.core.async_scanner import AsyncScanner  # noqa: E402
from xssentinel.core.requester import Requester  # noqa: E402
from xssentinel.core.scanner import Scanner  # noqa: E402
from xssentinel.core.session import SessionManager  # noqa: E402

PAYLOAD = "<img src=x onerror=alert(1)>"
MAX_PAYLOADS = 3
MAX_TRANSFORMS = 1


class _State:
    def __init__(self):
        self.lock = threading.Lock()
        self.issued: set[str] = set()
        self.events: list[dict] = []


class _Server(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        # Clients legitimately close keep-alive sockets when a scan ends.
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


class _Handler(BaseHTTPRequestHandler):
    # HTTP/1.0 closes each response: robust on this host's throttled loopback
    # and sufficient for the tiny fixture (no keep-alive is under measurement).
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    @property
    def state(self) -> _State:
        return self.server.state

    def _event(self, status: int, payload_present: bool = False):
        ua = self.headers.get("User-Agent", "")
        if "HeadlessChrome" in ua or "Playwright" in ua:
            client = "browser"
        elif "aiohttp" in ua:
            client = "async-http"
        elif "python-requests" in ua:
            client = "sync-http"
        else:
            client = "other"
        with self.state.lock:
            self.state.events.append({
                "arm": getattr(self.server, "arm", "unset"),
                "method": self.command,
                "path": urlsplit(self.path).path,
                "status": status,
                "client": client,
                "cookie_present": bool(self.headers.get("Cookie")),
                "payload_present": payload_present,
            })

    def _send(self, status: int, body: bytes = b"", headers: dict | None = None):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    @staticmethod
    def _authorized(header: str, issued: set[str]) -> bool:
        for part in header.split(";"):
            if "=" not in part:
                continue
            name, value = part.strip().split("=", 1)
            if name == "sid" and value in issued:
                return True
        return False

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path in ("/bootstrap", "/bootstrap_safe"):
            sid = secrets.token_urlsafe(18)
            with self.state.lock:
                self.state.issued.add(sid)
            route = "/safe" if parts.path == "/bootstrap_safe" else "/protected"
            body = (f'<html><body><a href="{route}?q=probe">protected</a>'
                    '</body></html>').encode("utf-8")
            self._event(200)
            self._send(200, body, {"Set-Cookie": f"sid={sid}; Path=/; HttpOnly"})
            return
        if parts.path in ("/protected", "/safe"):
            with self.state.lock:
                authorized = self._authorized(self.headers.get("Cookie", ""),
                                              self.state.issued)
            if not authorized:
                self._event(302)
                self._send(302, headers={"Location": "/login"})
                return
            query = parse_qs(parts.query).get("q", [""])[0]
            payload_present = "<img" in query.lower()
            rendered = html.escape(query) if parts.path == "/safe" else query
            body = ("<!doctype html><html><body><div id=result>bootstrapped "
                    + rendered + "</div></body></html>").encode("utf-8")
            self._event(200, payload_present)
            self._send(200, body)
            return
        if parts.path == "/login":
            self._event(200)
            self._send(200, b"<html><body>login wall</body></html>")
            return
        self._event(404)
        self._send(404, b"not found")

    def do_POST(self):
        parts = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if parts.path == "/login" and form.get("username") == ["alice"] \
                and form.get("password") == ["wonderland"]:
            sid = secrets.token_urlsafe(18)
            with self.state.lock:
                self.state.issued.add(sid)
            self._event(302)
            self._send(302, headers={"Location": "/protected?q=form",
                                     "Set-Cookie": f"sid={sid}; Path=/; HttpOnly"})
            return
        self._event(401)
        self._send(401, b"invalid credentials")


def _cookie_snapshot(requester: Requester) -> list[dict]:
    return [{"name": cookie.name, "value": cookie.value or "",
             "domain": cookie.domain or None, "path": cookie.path or "/"}
            for cookie in requester.session.cookies]


def _cookie_dict(requester: Requester) -> dict:
    return {cookie.name: cookie.value or "" for cookie in requester.session.cookies}


def _finding_rows(findings) -> list[dict]:
    rows = []
    for finding in findings:
        data = finding.data if hasattr(finding, "data") else dict(finding)
        headless = data.get("headless") or {}
        rows.append({
            "type": data.get("type"),
            "url": data.get("url"),
            "param": data.get("param"),
            "payload": data.get("payload"),
            "severity": data.get("severity"),
            "confidence": data.get("confidence"),
            "evidence_class": data.get("evidence_class"),
            "detail": data.get("detail"),
            "headless": {key: headless.get(key) for key in
                         ("available", "confirmed", "outcome", "detail")},
        })
    return rows


def _summarize(findings) -> dict:
    rows = _finding_rows(findings)
    return {
        "findings_count": len(rows),
        "findings": rows,
        "http_detected": bool(rows),
        "browser_executed": any(row["headless"].get("confirmed") is True
                                or row["evidence_class"] == "browser-executed"
                                for row in rows),
        "browser_refuted": any(row["evidence_class"] == "browser-refuted"
                               for row in rows),
    }


def _run_sync(base: str, start: str, *, cookies: dict | None = None,
              auth_cookies: list[dict] | None = None,
              requester: Requester | None = None,
              params: dict | None = None) -> tuple[dict, dict]:
    req = requester or Requester(timeout=8, cookies=cookies or {})
    scanner = Scanner(
        requester=req, use_headless=True, max_payloads=MAX_PAYLOADS,
        max_transforms=MAX_TRANSFORMS, crawl=True, crawl_depth=1,
        scope=base, crawl_engine="static", dom_engine="off",
        advanced_layers=False, stored_auto=False, poc_verify=False,
        custom_payloads=[PAYLOAD], auth_cookies=auth_cookies or [],
        max_requests=80, threads=1)
    started = time.monotonic()
    findings = scanner.scan_target(start, params=params or {})
    summary = _summarize(findings)
    summary["elapsed_s"] = round(time.monotonic() - started, 3)
    summary["requests_made"] = scanner.requests_made
    summary["live_jar_cookie_names"] = sorted(_cookie_dict(req))
    return summary, _cookie_dict(req)


async def _run_async(base: str, start: str, *, cookies: dict | None = None,
                     auth_cookies: list[dict] | None = None,
                     params: dict | None = None) -> tuple[dict, dict]:
    scanner = AsyncScanner(
        max_concurrent=4, max_payloads=MAX_PAYLOADS,
        max_transforms=MAX_TRANSFORMS, timeout=8, crawl=True, crawl_depth=1,
        dom_engine="off", advanced_layers=False, stored_auto=False,
        use_headless=True, custom_payloads=[PAYLOAD], cookies=cookies or {},
        auth_cookies=auth_cookies or [], max_requests=80)
    started = time.monotonic()
    findings = [finding async for finding in scanner.scan(start, params=params or {})]
    summary = _summarize(findings)
    summary["elapsed_s"] = round(time.monotonic() - started, 3)
    summary["requests_made"] = scanner.requests_made
    summary["operator_cookie_names"] = sorted(cookies or {})
    return summary, dict(cookies or {})


def _run_async_thread(coroutine):
    """Run aiohttp outside Playwright sync's greenlet/event-loop thread."""
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="p409-async") as pool:
        return pool.submit(lambda: asyncio.run(coroutine)).result()


def _oracle(browser, base: str) -> dict:
    results = {}
    for name, path, setup in (
        ("vulnerable", "/protected", "bootstrap"),
        ("safe", "/safe", "bootstrap"),
        ("anonymous", "/protected", "anonymous"),
        ("form_login", "/protected", "form"),
    ):
        context = browser.new_context()
        try:
            if setup == "bootstrap":
                context.request.get(base + "/bootstrap")
            elif setup == "form":
                context.request.post(base + "/login", form={
                    "username": "alice", "password": "wonderland"})
            page = context.new_page()
            dialogs = []
            page.on("dialog", lambda dialog, box=dialogs: (
                box.append(dialog.message), dialog.dismiss()))
            page.goto(base + path + "?q=" + PAYLOAD, wait_until="domcontentloaded",
                      timeout=30000)
            page.wait_for_timeout(500)
            results[name] = bool(dialogs)
        finally:
            context.close()
    return results


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tree", required=True)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--host", default="localhost",
                        help="hostname used for the self-hosted target; "
                             "aiohttp 3.14 rejects IP-origin cookies unless unsafe")
    parser.add_argument("--bind", default="127.0.0.1",
                        help="local bind address for the self-hosted target")
    args = parser.parse_args()
    if args.tree == "UNOWNED":
        parser.error("--tree must identify the measured tree")

    state = _State()
    server = _Server((args.bind, 0), _Handler)
    server.state = state
    server.arm = "unset"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://{args.host}:{server.server_address[1]}"
    arms = []
    headless_cookie_names: list[list[str]] = []
    original_verify = verifier.verify_headless

    def record(entry):
        # Per-arm progress: on a degraded loopback a silent 10-minute hang is
        # indistinguishable from progress.  Print the measured facts, no verdict.
        arms.append(entry)
        summary = entry["summary"]
        print(f"{entry['arm']:32} http={summary['http_detected']} "
              f"exec={summary['browser_executed']} "
              f"refuted={summary['browser_refuted']} "
              f"headless={entry['headless_cookie_names']}", flush=True)

    def capture_verify(*positional, **kwargs):
        cookies = kwargs.get("cookies")
        if isinstance(cookies, dict):
            headless_cookie_names.append(sorted(cookies))
        elif cookies:
            headless_cookie_names.append(sorted(str(cookie.name) for cookie in cookies))
        else:
            headless_cookie_names.append([])
        return original_verify(*positional, **kwargs)

    def reset(arm):
        server.arm = arm
        with state.lock:
            state.events.clear()
        headless_cookie_names.clear()

    def events():
        with state.lock:
            return list(state.events)

    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            try:
                oracle = _oracle(browser, base)
            finally:
                browser.close()
        oracle_valid = oracle == {"vulnerable": True, "safe": False,
                                  "anonymous": False, "form_login": True}
        if not oracle_valid:
            print(f"ABORT: browser oracle controls invalid: {oracle}", flush=True)
            return 2

        verifier.verify_headless = capture_verify
        for engine in ("sync", "async"):
            for target, route in (("bootstrap_vulnerable", "/protected"),
                                  ("bootstrap_safe", "/safe")):
                arm = f"{engine}:{target}"
                reset(arm)
                start = base + ("/bootstrap_safe" if target == "bootstrap_safe"
                                else "/bootstrap")
                if engine == "sync":
                    summary, _cookies = _run_sync(base, start)
                else:
                    summary, _cookies = _run_async_thread(_run_async(base, start))
                record({"arm": arm, "engine": engine, "target": target,
                             "start": start, "summary": summary,
                             "headless_cookie_names": list(headless_cookie_names),
                             "events": events()})

            # Explicit operator cookie: replay boundary positive control.
            arm = f"{engine}:explicit_cookie"
            reset(arm)
            response = Requester(timeout=8).get(base + "/bootstrap")
            cookie = response.cookies.get("sid")
            if not cookie:
                print("ABORT: bootstrap did not issue sid", flush=True)
                return 2
            start = base + "/protected"
            if engine == "sync":
                summary, _cookies = _run_sync(
                    base, start, cookies={"sid": cookie}, params={"q": "probe"})
            else:
                summary, _cookies = _run_async_thread(_run_async(
                    base, start, cookies={"sid": cookie}, params={"q": "probe"}))
            record({"arm": arm, "engine": engine,
                         "target": "explicit_cookie", "start": start,
                         "summary": summary,
                         "headless_cookie_names": list(headless_cookie_names),
                         "events": events()})

            # Anonymous negative control.
            arm = f"{engine}:anonymous"
            reset(arm)
            start = base + "/protected"
            if engine == "sync":
                summary, _cookies = _run_sync(base, start, params={"q": "probe"})
            else:
                summary, _cookies = _run_async_thread(_run_async(
                    base, start, params={"q": "probe"}))
            record({"arm": arm, "engine": engine, "target": "anonymous",
                         "start": start, "summary": summary,
                         "headless_cookie_names": list(headless_cookie_names),
                         "events": events()})

            # Documented form-login snapshot path.
            arm = f"{engine}:form_login"
            reset(arm)
            login_req = Requester(timeout=8)
            manager = SessionManager(login_req)
            ok = manager.login_form(base + "/login",
                                    {"username": "alice",
                                     "password": "wonderland"},
                                    success_marker="bootstrapped")
            if not ok:
                print(f"ABORT: {engine} form-login setup failed", flush=True)
                return 2
            snapshot = _cookie_snapshot(login_req)
            start = base + "/protected"
            if engine == "sync":
                summary, _cookies = _run_sync(
                    base, start, requester=login_req, auth_cookies=snapshot,
                    params={"q": "probe"})
            else:
                summary, _cookies = _run_async_thread(_run_async(
                    base, start, cookies=_cookie_dict(login_req),
                    auth_cookies=snapshot, params={"q": "probe"}))
            record({"arm": arm, "engine": engine, "target": "form_login",
                         "start": start, "summary": summary,
                         "headless_cookie_names": list(headless_cookie_names),
                         "events": events()})

            # Real CLI form-login shape: async receives auth_cookies only.
            # The explicit-cookie form_login arm above remains a positive
            # control; this arm measures whether the aiohttp main session is
            # actually seeded with the CLI's captured login snapshot.
            arm = f"{engine}:form_login_auth_only"
            reset(arm)
            start = base + "/protected"
            if engine == "sync":
                summary, _cookies = _run_sync(
                    base, start, requester=login_req, auth_cookies=snapshot,
                    params={"q": "probe"})
            else:
                summary, _cookies = _run_async_thread(_run_async(
                    base, start, auth_cookies=snapshot, params={"q": "probe"}))
            record({"arm": arm, "engine": engine,
                         "target": "form_login_auth_only", "start": start,
                         "summary": summary,
                         "headless_cookie_names": list(headless_cookie_names),
                         "events": events()})
    finally:
        verifier.verify_headless = original_verify
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    by_arm = {arm["arm"]: arm for arm in arms}
    engine_controls_valid = all(
        by_arm[f"{engine}:explicit_cookie"]["summary"]["browser_executed"]
        and not by_arm[f"{engine}:anonymous"]["summary"]["http_detected"]
        and not by_arm[f"{engine}:bootstrap_safe"]["summary"]["http_detected"]
        and by_arm[f"{engine}:form_login"]["summary"]["browser_executed"]
        for engine in ("sync", "async"))
    if not engine_controls_valid:
        print("ABORT: engine controls invalid; no verdict written", flush=True)
        for arm in arms:
            print(arm["arm"], json.dumps(arm["summary"], ensure_ascii=False),
                  flush=True)
            counts = Counter((event["path"], event["client"], event["status"],
                              event["cookie_present"])
                             for event in arm["events"])
            print("  events(path/client/status/cookie_present):", dict(counts),
                  flush=True)
        return 2

    artifact = {
        "phase": "409",
        "tree": args.tree,
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "method": ("serial sync/async engines; same custom payload and small "
                   "budget; target-issued cookie bootstrap -> crawled protected "
                   "reflection; cookie values/full headers never recorded"),
        "payload": PAYLOAD,
        "host": args.host,
        "aiohttp_version": __import__("aiohttp").__version__,
        "budget": {"max_payloads": MAX_PAYLOADS,
                   "max_transforms": MAX_TRANSFORMS, "max_requests": 80},
        "controls": {"browser_oracle": oracle,
                     "browser_oracle_valid": oracle_valid,
                     "engine_controls_valid": engine_controls_valid},
        "arms": arms,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(artifact, indent=2, ensure_ascii=False),
                        encoding="utf-8")
    for arm in arms:
        summary = arm["summary"]
        print(f"{arm['arm']:34} findings={summary['findings_count']} "
              f"executed={summary['browser_executed']} "
              f"refuted={summary['browser_refuted']} "
              f"headless_cookies={arm['headless_cookie_names']}", flush=True)
    print(f"controls_valid=True wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
