"""Failure classification and bounded recovery suggestions (Stage B).

A reflector does not retry forever. It turns an observation into one of a
closed set of signals and at most one next action; the executor caps how many
times a suggestion may be followed. If the signal needs a human (auth lost,
scope violation), it says so instead of inventing a bypass.
"""
from __future__ import annotations

from .contracts import AGENT_SIGNALS, Action, Observation, Reflection

__all__ = ["Reflector"]

_TRANSPORT = ("timeout", "timed out", "connection", "dns", "network",
              "unreachable", "connect")
_AUTH = ("401", "403", "login", "session", "csrf", "unauthorized", "forbidden")
_SCOPE = ("out of scope", "scope_denied", "outside allow", "policy_denied")
_WAF = ("waf", "blocked", "captcha", "429", "challenge")
_PARSER = ("json", "parse", "decode", "lxml", "traceback")


def _next_action(name: str, args: dict, why: str) -> Action | None:
    from .planner import _action
    try:
        return _action(name, args, why)
    except ValueError:
        return None


class Reflector:
    """Map one observation to a signal and (optionally) one next action."""

    def classify(self, observation: Observation) -> str:
        if not observation.ok:
            text = (observation.error or "").lower()
            if any(token in text for token in _SCOPE):
                return "scope"
            if any(token in text for token in _AUTH):
                return "auth_lost"
            if any(token in text for token in _TRANSPORT):
                return "transport"
            if any(token in text for token in _WAF):
                return "waf"
            if any(token in text for token in _PARSER):
                return "parser"
            return "no_signal"
        for signal in observation.signals:
            if signal in AGENT_SIGNALS:
                return signal
        return "no_signal"

    def reflect(self, observation: Observation, action: Action,
                context: dict | None = None) -> Reflection:
        context = context or {}
        signal = self.classify(observation)
        url = str(context.get("url") or action.args.get("url") or "")
        param = str(context.get("param") or action.args.get("param") or "q")

        if signal == "confirmed":
            return Reflection(signal, None, "deterministic evidence accepted")
        if signal == "candidate":
            suggestion = _next_action(
                "xssentinel_verify", {"url": url, "param": param},
                "a candidate reached a sink; replay through the same judge")
            return Reflection(signal, suggestion,
                              "unconfirmed candidate needs one replay")
        if signal == "transport":
            suggestion = _next_action(
                "xssentinel_profile", {"url": url, "param": param},
                "transport failed; recheck reachability with a cheap probe")
            return Reflection(signal, suggestion, "retry cheaply, not the full scan")
        if signal == "waf":
            suggestion = _next_action(
                "xssentinel_propose", {"url": url, "param": param},
                "WAF/challenge observed; try generated payload variants")
            return Reflection(signal, suggestion,
                              "switch from corpus to generated candidates")
        if signal == "parser":
            suggestion = _next_action(
                "xssentinel_profile", {"url": url, "param": param},
                "response shape unexpected; re-profile the context")
            return Reflection(signal, suggestion, "re-read the reflection context")
        if signal == "auth_lost":
            return Reflection(signal, None,
                              "re-authentication needs the operator or an auth flow")
        if signal == "scope":
            return Reflection(signal, None,
                              "scope violation is not a thing to work around")
        return Reflection(signal, None, "nothing actionable in the observation")
