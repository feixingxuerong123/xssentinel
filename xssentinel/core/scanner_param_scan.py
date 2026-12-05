"""Stage helpers behind ``Scanner._scan_param`` (extracted 2026-12).

``_scan_param`` had reached 436 lines with 66 top-level statements and 46 local
names, four of which (``marker_escaped``, ``confirmed``, ``csp_strict``,
``effective_max``) were written by stages more than a screen apart.  Every
stage that could be named outlived its locals as a method here, driven by one
``ParamScanState``:

    build queue -> structured pre-encode -> CSP gates -> payload loop -> fallbacks

``Scanner._scan_param`` keeps the wiring the parity tests pin (the probe
request, ``ctx.find_reflected_marker``, ``marker = reflected_marker`` and the
quote-escaping probe) and calls the stages in their original order.  Behaviour
is unchanged: same requests in the same order, same early returns, same
coverage records.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import csp as csp_mod
from . import pre_encode as pre_mod
from . import reflection_profile as rp_mod
from .logger import get_logger

_log = get_logger("scanner")


@dataclass
class ParamScanState:
    """The values one parameter's scan carries between stages.

    Fields are grouped by the stage that first fills them; a stage may only
    write the fields it owns, which is the whole point of naming them.
    """

    #: request identity -- set once, never mutated.
    req: Any
    url: str
    method: str
    params: Dict[str, Any]
    data: Dict[str, Any]
    param: str
    is_body: bool

    #: reflection verdict (probe stage).
    marker: str = ""
    sent_marker: str = ""
    prefix_pad: int = 0
    resp: Any = None
    context: str = ""
    extra_contexts: List[str] = field(default_factory=list)
    marker_escaped: bool = False
    waf_info: Dict[str, Any] = field(default_factory=dict)

    #: candidate queue (build stage).
    transform_priority: Any = None
    bases: List[Any] = field(default_factory=list)
    profile: Optional[Dict[str, Any]] = None

    #: structured pre-encode stage.
    orig_value: str = ""
    enc_struct: str = "none"

    #: budget gates.
    confirmed: bool = False
    csp_hdr: str = ""
    csp_strict: bool = False
    effective_max: int = 1
    quote_escaped: bool = False
    native_marker: bool = False


class ParamScanMixin:
    """The five stages of a per-parameter reflected-XSS scan.

    Mixed into ``Scanner``; every stage returns ``None`` and mutates ``st``,
    because the stages are a pipeline over one parameter, not a library.
    """

    def _ps_build_queue(self, st: ParamScanState) -> None:
        """Candidates: context corpus + polyglots + profile-driven surfaces."""
        # Build candidate payloads for this context + cross-context polyglots.
        candidates, polies = self._build_candidates(st.context, st.marker_escaped)
        # Phase 31: reflection profile -- ONE sandwich probe reveals which
        # special characters survive the filter/encoder.  Payloads whose
        # critical characters are gone move to the back (stable reorder)
        # and transform chains that can restore them are tried first.
        st.transform_priority = None
        st.bases = candidates + polies
        # Phase 177: queue a small candidate slice for each additional
        # reflection context AFTER the primary queue.  The payload-loop cap
        # (effective_max) is untouched, so single-reflection behaviour and
        # request counts are identical; extras only fire when the primary's
        # payloads leave budget unspent.
        if st.extra_contexts:
            _seen = {b.get("payload") for b in st.bases if isinstance(b, dict)}
            for _xc in st.extra_contexts:
                for p in self._build_candidates(_xc, st.marker_escaped)[0]:
                    if isinstance(p, dict) and p.get("payload") not in _seen:
                        _seen.add(p.get("payload"))
                        st.bases.append(p)
        st.bases, st.transform_priority, st.profile = self._prioritize_bases(
            st.req, st.url, st.method, st.params, st.data, st.param, st.is_body,
            st.bases, st.context, st.marker_escaped)
        # Phase 188: keep the profile reachable at record time -- the
        # kxss-style meta-char triage belongs on the finding (report users
        # read it), not only in the queue ordering.
        _prof_store = getattr(self, "_reflection_profiles", None)
        if _prof_store is None:
            _prof_store = {}
            self._reflection_profiles = _prof_store
        _prof_store[(st.url, st.param)] = st.profile
        # Phase 353 adaptive transform budget: a full raw reflection with no
        # WAF means the server is not filtering the special characters the
        # ladder exists to restore, so only the first four families are worth
        # paying for.  XSS_ADAPTIVE_BUDGET=0 is the A/B switch.
        st.adaptive_cap = None
        if (os.environ.get("XSS_ADAPTIVE_BUDGET", "1") != "0"
                and os.environ.get("XSS_BUDGET_V2", "1") != "0"):
            try:
                if (isinstance(st.profile, dict)
                        and st.profile.get("full_reflection")
                        and not (st.waf_info or {}).get("waf")):
                    st.adaptive_cap = 4
            except Exception:
                st.adaptive_cap = None
        # Phase 96: RCDATA breakout surfacing.  When the marker reflected
        # inside <textarea>/<title>/<xmp>, direct injections are inert
        # (the verifier correctly rejects them) while the closing-tag
        # breakout is the one vector that actually fires on raw echo.
        # The corpus has no breakout payloads, so prepend generated
        # variants built from the top candidates -- zero extra probe
        # requests, the profile already knows.
        st.bases, _rcd_tag = rp_mod.surface_rcdata_breakouts(st.profile, st.bases)
        if _rcd_tag and self.verbose:
            _log.debug(f"    [rcdata] reflection inside <{_rcd_tag}> -> "
                       "breakout variants lead the queue")
        # Phase 364: same idea, three more measured shapes -- all generated
        # from the existing queue, so a healthy endpoint pays nothing.
        #   * prefix bypass: the sandwich probe was rejected outright while
        #     the plain marker reflected (whole-value WAF) or only its
        #     leading characters were entity-encoded (prefix encoder).
        #   * noscript breakout: the token sits in RAWTEXT.
        #   * srcdoc entity: the token sits in an iframe[srcdoc] value.
        if st.profile is None and not st.marker_escaped:
            _prefixes = (("0" * st.prefix_pad, "\x00") if st.prefix_pad
                         else rp_mod.PREFIX_BYPASS_PREFIXES)
            st.bases, _pfx_tag = rp_mod.surface_prefix_bypasses(st.bases, _prefixes)
            if _pfx_tag and self.verbose:
                _log.debug(f"    [prefix] probe rejected -> {_prefixes} "
                           "variants lead the queue")
        _nos_seeds = None
        if isinstance(st.profile, dict) and st.profile.get("noscript_tag"):
            # The reflection may be classified as url_href (meta refresh) or
            # something else; the breakout itself must be a real tag, so seed
            # from the HTML corpus head instead of the classified corpus.
            _nos_seeds = self._build_candidates("html_element", False)[0][:3]
        st.bases, _nos_tag = rp_mod.surface_noscript_breakouts(
            st.profile, st.bases, seeds=_nos_seeds)
        if _nos_tag and self.verbose:
            _log.debug("    [noscript] reflection inside <noscript> -> "
                       "breakout variants lead the queue")
        st.bases, _srcdoc_tag = rp_mod.surface_srcdoc_entities(st.profile, st.bases)
        if _srcdoc_tag and self.verbose:
            _log.debug("    [srcdoc] reflection inside iframe[srcdoc] -> "
                       "entity-spelled handler variants lead the queue")
        # Phase 95: profile-backed escape convergence.  ``is_marker_escaped``
        # looks at the characters ADJACENT to the marker, but for a plain
        # alphanumeric marker echoed inside an element body those neighbours
        # are the page's own structural characters, which no server encodes
        # -- so the Phase 27-1 check returned False on exactly the endpoints
        # it was written for and the convergence budget never kicked in
        # (escaped cases paid ~203 requests instead of ~10).  The sandwich
        # probe is authoritative: a working encoder must reflect the probed
        # characters as entities, and when every character REQUIRED to break
        # out of this context comes back encoded, converge exactly as if the
        # adjacent-entity check had fired.
        if (not st.marker_escaped
                and rp_mod.profile_says_encoded(st.profile, st.context)):
            st.marker_escaped = True
            if self.verbose:
                _log.debug("    [converge] sandwich profile proves the "
                           "encoder is solid -> shrinking budget")
        # Phase 27-1: when the marker is escaped, also cap the total payload
        # budget at 3 (2 candidates + 1 polyglot) so we don't iterate through
        # the full max_payloads budget on an encoded reflection.

    def _ps_pre_encode(self, st: ParamScanState) -> None:
        """Structured (base64/JSON/JWT) values: re-wrap before payloads."""
        # Phase 34: structured-param pre-encoding (DalFox-style).  Values
        # carried in base64 / double-base64 / JSON / JWT containers never
        # see raw payloads -- the container must be re-wrapped or the app
        # decodes garbage.  A hit here skips the plain-text loop entirely.
        st.orig_value = (st.data.get(st.param) if st.is_body else st.params.get(st.param)) or ""
        st.enc_struct = pre_mod.detect_structure(st.orig_value)
        st.confirmed = False
        if st.enc_struct != "none":
            if self.verbose:
                _log.debug(f"    [pre-encode] param '{st.param}' uses {st.enc_struct}")
            st.confirmed = self._try_pre_encoded(
                st.req, st.url, st.method, st.params, st.data, st.param, st.is_body,
                st.orig_value, st.enc_struct, st.context)
            if st.confirmed:
                self.coverage.record_param(st.url, st.param, in_body=st.is_body,
                                           method=st.method, confirmed=True)
                self.coverage.record_finding(st.url, st.method)
        # Phase 35: CSP-aware budget gating.  A strict CSP (inline scripts
        # blocked and the analyzer found NO bypass path) makes inline
        # reflection payloads futile -- cut the budget to a small probe set
        # (same rationale as the Phase 27-1 encoded-marker early-stop) and
        # skip the position-shift fallback.  Bypassable / absent CSP keeps
        # the full budget.
        # Phase 35/36: CSP header extraction shared by the budget gate
        # and the nonce-leak exploitation below.
        st.csp_hdr = ""
        try:
            st.csp_hdr = st.resp.headers.get("Content-Security-Policy") or ""
        except Exception:
            st.csp_hdr = ""
        st.csp_strict = bool(st.csp_hdr) and csp_mod.is_strict_inline(st.csp_hdr)
        if st.csp_strict:
            self.coverage.touch_layer(st.url, "L1_csp_gate", st.method,
                                      detail="strict CSP -> inline budget cut")
            if self.verbose:
                _log.debug("    [csp] strict CSP detected -> budget cut")
        # Phase 36: CSP nonce-leak exploitation.  When a nonce CSP is in
        # place AND the nonce leaks near the reflection point, fire a
        # script carrying the REAL nonce.  The verifier allowlists the
        # nonce against the response's own CSP header, so a server that
        # rotates nonces per request cannot be falsely confirmed.
        if not st.confirmed and st.csp_hdr:
            st.confirmed = self._try_csp_nonce(
                st.req, st.url, st.method, st.params, st.data, st.param, st.is_body,
                st.csp_hdr, st.resp.text, st.marker, st.context) or st.confirmed
        # Phase 187: CSP gadget chain.  A strict script-src that still
        # allowlists a known gadget host (JSONP endpoint, Angular CDN, ...)
        # re-opens script execution; inline payloads cannot confirm it (CSP
        # blocks them) and only a browser can (the JSONP token rides a src
        # attribute, so no static verdict is honest).  Attempted before the
        # generic payload loop -- on such pages that loop is futile.
        if not st.confirmed and st.csp_hdr and st.context:
            st.confirmed = self._try_csp_gadget(
                st.req, st.url, st.method, st.params, st.data, st.param, st.is_body,
                st.csp_hdr, st.context) or st.confirmed

    def _ps_csp_gates(self, st: ParamScanState) -> None:
        """CSP header, nonce leak, gadget chain and the payload budget."""
        if st.marker_escaped:
            st.effective_max = 3
        elif st.csp_strict:
            st.effective_max = 4
        else:
            st.effective_max = self.max_payloads

    def _ps_payload_loop(self, st: ParamScanState) -> None:
        """Fire the candidate queue, bounded by budget and marker forms."""
        tried = 0
        # Phase 363: with every quoting style gone the quoted marker is a
        # syntax error at a block-statement sink, while the payload's own
        # unquoted argument survives; keep the author's style for those
        # pages (zero extra requests -- only the marker's shape changes).
        st.native_marker = rp_mod.quotes_dead(st.profile)
        for base in ([] if st.confirmed else st.bases):
            if tried >= st.effective_max:
                break
            self._check_cancel()
            tried += 1
            # Budget trim: form fan-out pays only for the first two candidate
            # payloads.  The primary form already preserves the payload's own
            # style (numeric for alert(1)), so a quote-escaping target usually
            # confirms on the first plain probe; the extra shapes exist for
            # operator payloads whose author wrote a quoted argument, and
            # scanning every corpus entry in four shapes was a 4x slowdown.
            marker_form_budget = 4 if (st.quote_escaped and tried <= 2) else 1
            # Phase 20-3: record the payload class being dispatched.
            pc_name = base.get("context", st.context) if isinstance(base, dict) else st.context
            self.coverage.record_param(st.url, st.param, in_body=st.is_body,
                                       method=st.method,
                                       payload_class=pc_name,
                                       payloads_sent=1)
            if self._try_payload(st.req, st.url, st.method, st.params, st.data, st.param, st.is_body,
                                 base["payload"], st.context, st.waf_info,
                                 max_transforms_override=(
                                     2 if st.marker_escaped else st.adaptive_cap),
                                 transform_priority=st.transform_priority,
                                 marker_forms=marker_form_budget,
                                 preserve_style=bool(
                                     isinstance(base, dict)
                                     and base.get("id") == "custom") or st.native_marker):
                # Phase 20-3: mark this param as confirmed.
                self.coverage.record_param(st.url, st.param, in_body=st.is_body,
                                           method=st.method, confirmed=True)
                self.coverage.record_finding(st.url, st.method)
                st.confirmed = True
                break  # one confirmed finding per param is enough

    def _ps_fallbacks(self, st: ParamScanState) -> None:
        """Bounded post-pass: encoding-first, JSONP, srcdoc, case swap, shift, HPP."""
        # Phase 307: bounded encoding retry.  A reflected marker does not
        # mean the raw payload survives: decode/normalize-then-reflect pages
        # (XSSMaze realworld-encoding 1-3, decode 3-4) echo the marker but
        # reject raw tags, and the ladder's token-rewriting encodings are
        # skipped by the Phase-157 guard before a request is ever sent.  The
        # same one-payload pass used for the not-reflected branch runs here,
        # after the normal candidates have failed (so confirmed params and
        # encoded reflections pay nothing).
        if (not st.confirmed and not st.marker_escaped and not st.csp_strict
                and not st.is_body):
            st.confirmed = self._try_encoding_first(
                st.req, st.url, st.method, st.params, st.data, st.param, st.is_body, st.resp)
        # Phase 364: a callback/JSONP endpoint answers with Content-Type
        # application/javascript and echoes the value as the function name.
        # The HTML corpus is inert there (the endpoint strips parentheses),
        # while a backtick call survives verbatim.  One request, and only on
        # a script media type -- measured XSSMaze callback/level2.
        if (not st.confirmed and not st.marker_escaped and not st.csp_strict
                and not st.is_body):
            st.confirmed = self._try_js_callback(
                st.req, st.url, st.method, st.params, st.data, st.param, st.is_body, st.resp)
            if st.confirmed:
                self.coverage.record_param(st.url, st.param, in_body=st.is_body,
                                           method=st.method, confirmed=True)
                self.coverage.record_finding(st.url, st.method)
        # Phase 364: handler-stripping sanitizers (XSSMaze
        # html5-sanitizer/level2 removes every literal ``on*=`` while the
        # browser still decodes entities inside an attribute VALUE such as
        # iframe[srcdoc]).  One bounded probe per unconfirmed HTML-element
        # reflection; the verifier only confirms an executable tree, so a
        # healthy endpoint pays one request and gains nothing.
        if (not st.confirmed and not st.marker_escaped and not st.csp_strict
                and not st.is_body and st.context == "html_element"):
            st.confirmed = self._try_srcdoc_bypass(
                st.req, st.url, st.method, st.params, st.data, st.param, st.is_body, st.context)
            if st.confirmed:
                self.coverage.record_param(st.url, st.param, in_body=st.is_body,
                                           method=st.method, confirmed=True)
                self.coverage.record_finding(st.url, st.method)
        # Phase 308: a case-inverting application turned our lowercase
        # <script>/alert/token into uppercase, so every payload above is
        # dead.  A swap-cased payload is restored by the same transform; the
        # reflected marker's exact swap-case spelling is the gate, so normal
        # pages and upper-first/titlecase pages pay nothing.
        if (not st.confirmed and not st.marker_escaped and not st.csp_strict
                and not st.is_body and st.marker != st.sent_marker
                and st.marker == st.sent_marker.swapcase()):
            st.confirmed = self._try_case_swap(
                st.req, st.url, st.method, st.params, st.data, st.param, st.is_body, st.resp)
        # Phase 33: parameter position shifting (Burp-style).  WAFs often
        # guard only the parameter's ORIGINAL location (query or body).
        # When a WAF is present and nothing confirmed, re-fire the top
        # payloads with the parameter cloned into the OTHER location --
        # the flipped is_body makes _set_param place it there.  Small
        # fixed budget (3 payloads x capped transforms) keeps cost low.
        if (not st.confirmed and not st.marker_escaped and not st.csp_strict
                and st.waf_info and st.waf_info.get("waf")):
            self._try_position_shift(
                st.req, st.url, st.method, st.params, st.data, st.param, st.is_body,
                st.bases, st.context, st.waf_info, st.transform_priority)
        # Phase 193: HPP (HTTP Parameter Pollution, dalfox --hpp parity).
        # Same parameter sent TWICE -- one occurrence the payload, the other
        # benign, BOTH orderings probed (Phase 315).  Backends and filters
        # disagree about which occurrence they inspect and which they
        # render: first-benign/second-payload catches filters reading the
        # first occurrence, first-payload/second-benign catches the mirror
        # (first value rendered, last value filter-checked -- measured on
        # XSSMaze hpp-level1).  WAF gate as before, widened with params the
        # operator's URL itself duplicated (dup evidence, no WAF needed).
        if (not st.confirmed and not st.marker_escaped and not st.csp_strict
                and ((st.waf_info and st.waf_info.get("waf"))
                     or st.param in getattr(self, "dup_params", ()))):
            st.confirmed = self._try_hpp(
                st.req, st.url, st.method, st.params, st.data, st.param, st.is_body,
                st.bases, st.context) or st.confirmed
