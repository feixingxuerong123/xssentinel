"""Tool dispatch for the agent loop (Stage B).

The executor talks to a :class:`ToolRunner`, never to a concrete scanner. That
keeps the loop testable with scripted observations and leaves the action space
open: a real deployment can add HTTP/MCP/browser runners without touching the
planner or executor.

``build_local_handlers`` provides one honest implementation for the CLI: it
calls the existing deterministic Scanner for ``scan`` and uses already-stored
evidence for ``verify``/``report``. It does not invent tools the product does
not have (no shell, no post-exploitation).
"""
from __future__ import annotations

import secrets
from typing import Any, Callable

from .contracts import Action, Observation

__all__ = ["LocalToolRunner", "ScriptedRunner", "ToolRunner", "build_local_handlers"]


def _new_action_id() -> str:
    return "act_" + secrets.token_hex(6)


def _coerce(result: Any, action: Action) -> Observation:
    if isinstance(result, Observation):
        if not result.action_id:
            object.__setattr__(result, "action_id", _new_action_id())
        return result
    if isinstance(result, BaseException):
        return Observation(_new_action_id(), action.name, False,
                           error=f"{type(result).__name__}: {result}")
    if not isinstance(result, dict):
        result = {"ok": True, "data": {"value": result}}
    signals = list(result.get("signals") or [])
    if not result.get("ok", True) and not signals:
        signals = ["transport"]
    return Observation(
        action_id=_new_action_id(),
        tool=action.name,
        ok=bool(result.get("ok", True)),
        summary=str(result.get("summary") or "")[:500],
        signals=signals,
        data=dict(result.get("data") or {}),
        error=result.get("error"),
        requests=int(result.get("requests") or 0),
        cost_usd=float(result.get("cost_usd") or 0.0),
    )


class ToolRunner:
    """Structural interface: ``supports(name)`` and ``__call__(action, context)``."""

    def supports(self, name: str) -> bool:
        raise NotImplementedError

    def __call__(self, action: Action, context: dict) -> Observation:
        raise NotImplementedError


class ScriptedRunner(ToolRunner):
    """Deterministic responses for harness and unit tests."""

    def __init__(self, results: list[Any]) -> None:
        self.results = list(results)
        self.calls: list[Action] = []

    def supports(self, name: str) -> bool:
        return True

    def __call__(self, action: Action, context: dict) -> Observation:
        self.calls.append(action)
        if not self.results:
            return Observation(_new_action_id(), action.name, False,
                               error="scripted runner exhausted",
                               signals=["transport"])
        result = self.results.pop(0)
        return _coerce(result, action)


class LocalToolRunner(ToolRunner):
    """Dispatch to a dict of callables, with exceptions turned into observations."""

    def __init__(self, handlers: dict[str, Callable]) -> None:
        self.handlers = dict(handlers)

    def supports(self, name: str) -> bool:
        return name in self.handlers

    def __call__(self, action: Action, context: dict) -> Observation:
        handler = self.handlers.get(action.name)
        if handler is None:
            return Observation(
                _new_action_id(), action.name, False,
                error=f"no handler for tool {action.name!r}",
                signals=["no_signal"])
        try:
            result = handler(dict(action.args), dict(context))
        except Exception as exc:  # a tool failure is an observation, not a crash
            # KeyboardInterrupt/SystemExit are NOT caught: the kill switch
            # must still be able to stop the process.
            result = exc
        return _coerce(result, action)


def build_local_handlers(options: dict | None = None) -> dict[str, Callable]:
    """Real handlers for the CLI, backed only by the existing scanner."""
    options = options or {}

    def _scan(args: dict, context: dict) -> dict:
        from ..core.requester import Requester
        from ..core.scanner import Scanner

        from urllib.parse import parse_qs, urlparse

        url = str(args.get("url") or context.get("url") or "")
        if not url:
            return {"ok": False, "error": "no target URL", "signals": ["no_signal"]}
        # The CLI hands us a URL with a query string; Scanner expects the
        # query as a params dict (same shape the REST worker builds).
        parsed = urlparse(url)
        base_url = parsed.scheme + "://" + parsed.netloc + parsed.path
        params = dict(context.get("params") or {}) or {
            key: values[0] for key, values in parse_qs(parsed.query).items()
        }
        requester = Requester(
            timeout=int(options.get("timeout") or 15),
            rate_limit=float(options.get("rate_limit") or 0),
        )
        scanner = Scanner(
            requester=requester,
            use_headless=bool(options.get("headless", False)),
            max_payloads=int(options.get("max_payloads") or 14),
            crawl=bool(options.get("crawl", False)),
            crawl_depth=int(options.get("crawl_depth") or 2),
            scope=options.get("scope"),
            dom_engine=str(options.get("dom_engine") or "auto"),
        )
        scanner.scan_target(base_url, method=str(args.get("method") or "GET"),
                            params=params)
        findings = [
            f.to_dict() if hasattr(f, "to_dict") else dict(f)
            for f in scanner.findings
        ]
        # The signal means "the deterministic engine emitted a high-confidence
        # finding", NOT "a browser executed it" -- the finding itself keeps
        # its own evidence_class (model-only / browser-unavailable / ...), so
        # nobody downstream can mistake the strength of the proof.
        weak = {"browser-refuted", "browser-error"}
        confirmed = [
            f for f in findings
            if str(f.get("category") or "xss") != "hygiene"
            and str(f.get("confidence") or "").lower() == "high"
            and str(f.get("evidence_class") or "") not in weak
        ]
        signals = ["confirmed"] if confirmed else (
            ["candidate"] if findings else ["no_signal"])
        return {
            "ok": True,
            "signals": signals,
            "summary": f"{len(confirmed)} evidence-backed finding(s) "
                       f"of {len(findings)} raw",
            "data": {"url": url, "findings": confirmed,
                     "raw_findings": findings},
            "requests": int(getattr(scanner, "requests_made", 0) or 0),
        }

    def _verify(args: dict, context: dict) -> dict:
        findings = list(context.get("findings") or [])
        confirmed = [f for f in findings
                     if str(f.get("category") or "xss") != "hygiene"
                     and str(f.get("confidence") or "").lower() == "high"
                     and str(f.get("evidence_class") or "")
                     not in ("browser-refuted", "browser-error")]
        return {
            "ok": True,
            "signals": ["confirmed"] if confirmed else ["no_signal"],
            "summary": f"{len(confirmed)} evidence-backed finding(s)",
            "data": {"findings": confirmed},
        }

    def _report(args: dict, context: dict) -> dict:
        findings = list(context.get("findings") or [])
        return {
            "ok": True,
            "signals": [],
            "summary": f"report with {len(findings)} finding(s)",
            "data": {"findings": findings,
                     "url": args.get("url") or context.get("url")},
        }

    return {
        "xssentinel_scan": _scan,
        "xssentinel_verify": _verify,
        "agent.report": _report,
    }
