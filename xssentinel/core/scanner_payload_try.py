"""The four phases of ``Scanner._try_payload``, one method per phase.

``_try_payload`` used to run all four inline: the marker-form plain probes with
their two response-driven retries, the transform ladder, the concat-stamp
retry, and the time-based OOB fallback.  Each phase already owned its own entry
condition and its own "a finding was recorded" return, so they are stages over
one state object rather than independent helpers -- the same shape
``scanner_param_scan.py`` uses for ``_scan_param``.

The request sequence is unchanged: the stages run in the original order, and
each returns ``True`` only after it has recorded a finding.  ``_try_payload``
still builds the marker forms and the variant list itself; the parity test in
tests/test_phase357_async_marker_parity.py pins
``verifier.stamp_forms_or_legacy`` inside that method, which is why the form
fan-out stays there.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

from . import transform
from . import verifier
from . import waf as wafmod
from .budget import BudgetExhausted, CircuitOpen
from .logger import get_logger

_log = get_logger("scanner")


@dataclass
class PayloadTryState:
    """One ``_try_payload`` invocation: the request, the marker, the probes."""

    req: Any
    url: str
    method: str
    params: Dict[str, Any]
    data: Any
    param: str
    is_body: bool
    context: Any
    token: str
    marked: str
    #: ``(form_name, effective_token, probe_text, chain_tag)`` per marker form.
    plain_probes: List[Tuple[str, str, str, List[str]]]


class PayloadTryMixin:
    """Stages of the reflected-payload probe ladder.

    Mixed into ``Scanner``; the stages return ``True`` as soon as a finding is
    recorded, which is what the caller returns to its own caller.
    """

    def _tp_plain_probes(self, st: PayloadTryState) -> bool:
        """Stage 1: one plain probe per marker form + the two bounded retries."""
        _retry_done = False
        for form, eff, probe_payload, chain in st.plain_probes:
            probe = self._set_param(st.params, st.data, st.param, probe_payload, st.is_body)
            try:
                presp = st.req.request(st.method, st.url, params=probe["params"],
                                    data=probe["data"])
                self._bump()
            except (BudgetExhausted, CircuitOpen):
                raise
            except Exception:
                continue
            text = presp.text or ""
            v = verifier.verify_semantic(
                text, eff,
                response_headers=dict(getattr(presp, "headers", {}) or {}))
            if v["confirmed"] and verifier.payload_survived(
                    text, probe_payload):
                self._record(st.req, st.url, st.method, st.param, st.is_body, "reflected",
                             st.context, probe_payload, chain, v, presp, eff)
                return True
            # Phase 363: two response-driven retries.  Each costs ONE probe
            # and fires only on the symptom it exists for, so healthy pages
            # (and the 194-case matrix) pay exactly what they paid before.
            retry = None
            if (not _retry_done and form != "numeric"
                    and probe_payload[:14] in text
                    and not verifier.payload_survived(text, probe_payload)):
                # (a) truncated reflection: the value starts intact and is
                # cut a few chars in, so the quoted marker (13 chars) never
                # lands whole.  The numeric marker is 12 chars shorter and
                # fits the observed 30-char windows (measured XSSMaze
                # realworld/level3 + truncation/level4).
                _m2, _e2, _f2 = verifier.stamp_form(probe_payload, st.token, "numeric")
                if _m2 != probe_payload and _e2 in _m2:
                    retry = (_m2, _e2, chain + ["marker:numeric"])
            elif (not _retry_done and presp.status_code in (403, 406, 429)
                    and len(probe_payload) <= 110):
                # (b) request-facade WAF: the payload was refused because the
                # inspection window saw it; re-send the same value behind a
                # benign prefix that pushes it past the window (measured
                # XSSMaze waf-facade/level2: 403 below ~100 bytes, 200 above).
                retry = ("a" * 100 + probe_payload, eff, chain + ["pad:100"])
            if retry is not None:
                _retry_done = True
                rp_payload, rp_eff, rp_chain = retry
                rprobe = self._set_param(st.params, st.data, st.param, rp_payload, st.is_body)
                try:
                    rresp = st.req.request(st.method, st.url, params=rprobe["params"],
                                        data=rprobe["data"])
                    self._bump()
                except (BudgetExhausted, CircuitOpen):
                    raise
                except Exception:
                    rresp = None
                if rresp is not None:
                    rt = rresp.text or ""
                    rv = verifier.verify_semantic(
                        rt, rp_eff,
                        response_headers=dict(getattr(rresp, "headers", {}) or {}))
                    if rv["confirmed"] and verifier.payload_survived(rt, rp_payload):
                        self._record(st.req, st.url, st.method, st.param, st.is_body,
                                     "reflected", st.context, rp_payload,
                                     rp_chain, rv, rresp, rp_eff)
                        return True
        return False

    def _tp_variant_ladder(self, st: PayloadTryState,
                           variants: List[Tuple[List[str], str]]) -> bool:
        """Stage 2: the transform ladder built by scanner_payload_variants."""
        # Try each variant.
        for tset, variant in variants:
            # Phase 157: skip a variant whose token the transform chain
            # destroyed.  ``verify_semantic`` matches the token with a plain
            # ``str.find``, so such a variant can never be confirmed -- it is
            # a request that can only ever return "not confirmed".
            #
            # Measured statically over the whole corpus (12 transform sets x
            # 1074 payloads): 7218 of 12888 variants (56%) are dead this way
            # (dom_clobber is worst: 11% survive).  Same bug family as
            # Phase 156 in scan_stored.  Verdict-neutral by construction: a
            # variant that cannot confirm can neither create an FN nor an FP.
            if st.token not in variant:
                continue
            probe = self._set_param(st.params, st.data, st.param, variant, st.is_body)
            try:
                resp = st.req.request(st.method, st.url, params=probe["params"],
                                   data=probe["data"])
                self._bump()
            except Exception:
                continue
            w = wafmod.detect(resp)
            if w["waf"]:
                with self._lock:
                    if not self.waf_name:
                        self.waf_name = w["waf"]
            if w["blocked"] and w["reason"]:
                continue  # blocked; try next transform
            v = verifier.verify_semantic(resp.text, st.token,
                                         response_headers=dict(resp.headers))
            if v["confirmed"]:
                # Phase 165: the token survived -- but did the PAYLOAD?  A
                # filter that rewrites the dangerous part while leaving the
                # token byte-identical (alert( -> blocked(, or stripping a
                # `data:text/html,` prefix) passes verify_semantic and proves
                # nothing: the shipped PoC then cannot reproduce, and a human
                # replaying it sees the neutered result.  Keep looking for a
                # variant that does survive instead of reporting one that does
                # not.  Measured on benchmark neg-filter-03/05.
                if not verifier.payload_survived(resp.text, variant):
                    continue
                self._record(st.req, st.url, st.method, st.param, st.is_body, "reflected",
                             st.context, variant, tset, v, resp, st.token)
                return True
        return False

    def _tp_concat_retry(self, st: PayloadTryState,
                         variants: List[Tuple[List[str], str]],
                         payload: str) -> bool:
        """Stage 3: the concat stamp, for keyword filters on literal callables."""
        # Phase 166: nothing confirmed with the plain stamp.  A keyword filter
        # rewrites a LITERAL callable while letting the concatenated form
        # through, so the payloads that survive are exactly the ones the old
        # marker could not carry -- the target was structurally unprovable
        # (measured: benchmark filter_keywords rewrites
        # alert|prompt|confirm|eval|function|setTimeout|setInterval|fetch|
        # XMLHttpRequest followed by "(" AND strips <script> and on*= tags).
        # Retry with the concat stamp.  Bounded to two requests and only
        # reached when everything above failed, so a target that confirms
        # normally pays nothing.
        concat_marked = verifier.mark(payload, st.token, style="concat")
        if concat_marked != st.marked:
            retry: list[tuple[list[str], str]] = [([], concat_marked)]
            for tset, _v in variants[:1]:
                v2 = concat_marked
                for t in tset:
                    v2 = transform.apply(t, v2)
                retry.append((list(tset) + ["concat_stamp"], v2))
            for tset, variant in retry:
                if st.token not in variant:
                    continue
                probe = self._set_param(st.params, st.data, st.param, variant, st.is_body)
                try:
                    resp = st.req.request(st.method, st.url, params=probe["params"],
                                       data=probe["data"])
                    self._bump()
                except Exception:
                    continue
                v = verifier.verify_semantic(
                    resp.text, st.token, response_headers=dict(resp.headers))
                if v["confirmed"] and verifier.payload_survived(resp.text,
                                                                variant):
                    self._record(st.req, st.url, st.method, st.param, st.is_body,
                                 "reflected", st.context, variant, tset, v, resp,
                                 st.token)
                    return True
        return False

    def _tp_time_based(self, st: PayloadTryState) -> None:
        """Stage 4: OOB resource-fetch fallback when a CSP blocks alert()."""
        # Phase 22-3: time-based fallback.  When the marker IS reflected
        # (we got here past the early return) but none of the standard
        # payloads confirmed execution, the target may have a strict CSP
        # that blocks alert().  Try resource-fetch payloads that trigger
        # an OOB callback -- if the browser fetches the callback resource,
        # we know the payload was parsed as HTML despite CSP.
        if self.oob and self._advanced_layers:
            try:
                from . import time_xss as tx_mod
                tx_mod.scan_time_based(
                    self, st.req, st.url, st.method, st.params, st.data, st.param, st.is_body)
                # Phase 176u: record AFTER the layer has actually run.  The
                # touch_layer used to sit before the call, so a failure on
                # entry -- a bad import, a renamed symbol -- still printed
                # "L7_time_based: ran" in the client's coverage matrix while
                # the CSP fallback had done nothing at all.  Same lie, same
                # fix as L6_dom_dynamic (scanner_layers.py:93-105), which is
                # the pattern copied here including the failed-status row.
                self.coverage.touch_layer(
                    st.url, "L7_time_based", st.method,
                    detail=f"fallback for param '{st.param}' (CSP may block alert)")
            except Exception as e:
                self.coverage.record_layer(st.url, "L7_time_based", st.method,
                                           status="failed",
                                           detail=f"{type(e).__name__}: "
                                                  f"{str(e)[:140]}")
                _log.warning("L7_time_based failed for %s (%s: %s); the CSP "
                             "fallback did not run on this parameter", st.url,
                             type(e).__name__, e)
