#!/usr/bin/env python3
"""Phase 408: remeasure the eleven Phase 391/401 onstart over-claims.

This is the SAME element/handler corpus as Phase 391, not a new hand-picked
corpus.  Every arm has one alert token; real Chromium, product verifier and
sandbox judge run independently.  Phase 393's oracle lesson is retained: each
arm gets a fresh browser context, and invalid controls abort without writing.

The dated Phase 391 artifact is never overwritten.  Pass --snapshot before|after
and an owned --tree explicitly: evidence with unknown provenance is not useful.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ["NO_PROXY"] = "127.0.0.1,localhost,::1"
os.environ["no_proxy"] = "127.0.0.1,localhost,::1"

from xssentinel.core import sandbox as S  # noqa: E402
from xssentinel.core import verifier as V  # noqa: E402

TOKEN = "xssv_p408"
MSG = f"xss_p408_{TOKEN}"
HEADERS = {"Content-Type": "text/html; charset=utf-8"}
ELEMENTS = ("marquee", "div", "span", "p", "section", "a", "img", "svg",
            "table", "input")
VOID = frozenset({"img", "input"})


class _Handler(BaseHTTPRequestHandler):
    body = "<p>placeholder</p>"

    def do_GET(self):
        data = self.body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


def _page(inner: str) -> str:
    return f"<!doctype html><html><body>{inner}</body></html>"


def _shapes() -> list[tuple[str, str]]:
    out = []
    for element in ELEMENTS:
        close = "" if element in VOID else f"</{element}>"
        out.append((f"<{element} onstart>",
                    _page(f'<{element} onstart="alert(\'{MSG}\')">x{close}')))
    out.append(("<div marquee onstart>",
                _page(f'<div marquee onstart="alert(\'{MSG}\')">x</div>')))
    out.append(("<div onstart + dispatch start>",
                _page(f'<div id="t" onstart="alert(\'{MSG}\')">x</div>'
                      '<script>document.getElementById("t")'
                      '.dispatchEvent(new Event("start"));</script>')))
    out.append(("<marquee onstart + start()>",
                _page(f'<marquee id="t" onstart="alert(\'{MSG}\')">x</marquee>'
                      '<script>document.getElementById("t").start();</script>')))
    out.append(("control_positive_onerror",
                _page(f'<img src=x onerror="alert(\'{MSG}\')">')))
    out.append(("control_negative_onclick",
                _page(f'<div onclick="alert(\'{MSG}\')">x</div>')))
    return out


def _browser(browser, port: int, html: str) -> tuple[bool, str, list[str]]:
    _Handler.body = html
    fired = {"hit": False, "msg": ""}
    errors: list[str] = []
    context = browser.new_context()
    try:
        page = context.new_page()
        page.on("dialog", lambda dialog, box=fired: (
            box.__setitem__("hit", True),
            box.__setitem__("msg", dialog.message),
            dialog.dismiss()))
        page.on("pageerror", lambda exc: errors.append(
            f"{type(exc).__name__}: {exc}"))
        page.goto(f"http://127.0.0.1:{port}/", wait_until="load",
                  timeout=15000)
        page.wait_for_timeout(900)
    finally:
        context.close()
    return fired["hit"], fired["msg"], errors


def _controls_valid(rows: dict[str, dict]) -> bool:
    return (
        rows["control_positive_onerror"]["browser_dialog"] is True
        and rows["control_negative_onclick"]["browser_dialog"] is False
        and rows["<marquee onstart>"]["browser_dialog"] is False
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--tree", required=True)
    parser.add_argument("--snapshot", choices=("before", "after"),
                        required=True)
    args = parser.parse_args()
    if args.tree == "UNOWNED":
        parser.error("--tree must identify the measured tree; UNOWNED is not evidence")

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    from playwright.sync_api import sync_playwright

    rows = []
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            try:
                browser_version = browser.version
                for label, html in _shapes():
                    verified = V.verify_semantic(html, MSG, HEADERS)
                    hit, message, page_errors = _browser(browser, port, html)
                    try:
                        judged = S.judge(html, MSG, sink="parser")
                        state = judged.state
                    except Exception as exc:
                        state = f"ERROR:{type(exc).__name__}"
                    rows.append({
                        "shape": label,
                        "html": html,
                        "html_sha256": hashlib.sha256(
                            html.encode("utf-8")).hexdigest()[:16],
                        "verifier_confirmed": bool(verified.get("confirmed")),
                        "verifier_detail": verified.get("detail"),
                        "sandbox_state": state,
                        "browser_dialog": hit,
                        "dialog_message": message,
                        "page_errors": page_errors,
                    })
                    print(f"{label:32} verifier={bool(verified.get('confirmed'))!s:5} "
                          f"sandbox={state:12} browser={hit}", flush=True)
            finally:
                browser.close()
    finally:
        server.shutdown()
        server.server_close()

    by_label = {row["shape"]: row for row in rows}
    controls_valid = _controls_valid(by_label)
    if not controls_valid:
        print("ABORT: controls invalid -- no verdict is written", flush=True)
        return 2

    verifier_only = sorted(row["shape"] for row in rows
                           if row["verifier_confirmed"]
                           and not row["browser_dialog"]
                           and not row["shape"].startswith("control_"))
    live = sorted(row["shape"] for row in rows
                  if row["verifier_confirmed"] and row["browser_dialog"]
                  and not row["shape"].startswith("control_"))
    oracle_errors = sorted({row["shape"] for row in rows
                            if row["page_errors"]
                            and not row["shape"].startswith("control_")})
    artifact = {
        "phase": "408",
        "snapshot": args.snapshot,
        "tree": args.tree,
        "meta": {
            "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
            "method": ("Phase 391's exact 15-arm corpus; product verifier + "
                       "sandbox judge + fresh-context real Chromium dialog"),
            "token": MSG,
            "chromium": browser_version,
            "elements": list(ELEMENTS),
            "controls_valid": controls_valid,
        },
        "summary": {
            "arms": len(rows),
            "controls_valid": controls_valid,
            "oracle_page_errors": oracle_errors,
            "verifier_only": verifier_only,
            "live": live,
        },
        "rows": rows,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(artifact, indent=2, ensure_ascii=False),
                        encoding="utf-8")
    print(f"\ncontrols_valid={controls_valid} "
          f"verifier_only={len(verifier_only)} live={len(live)} "
          f"oracle_page_errors={oracle_errors}")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
