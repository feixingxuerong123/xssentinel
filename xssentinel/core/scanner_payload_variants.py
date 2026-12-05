"""Payload-variant ladder assembly for ``Scanner._try_payload``.

Phase 373: ``_try_payload`` spent 108 of its 327 lines merely *deciding which
payloads to send* -- four independent sources (static transforms, context
mutations, multi-encoding chains, WAF bypass chains) plus the Phase 31 profile
ordering.  None of that touches ``self`` except through ``verbose``, so it is a
pure function of (marked payload, context, WAF) and now lives here: the probe
orchestrator in ``scanner.py`` keeps the request loop, the verification and the
recording, and this module keeps the ladder.  Behaviour is unchanged by
construction -- the body was moved verbatim.
"""

from __future__ import annotations

import os

from . import bypass as bypass_mod
from . import ctx_mutation as ctx_mut
from . import multi_encode as me_mod
from . import transform
from . import verifier
from .findings import _DEFAULT_TRANSFORMS
from .logger import get_logger

_log = get_logger(__name__)


def build_variants(marked, token, context, waf_name, effective_max_transforms,
                   transform_priority=None, verbose=False):
    """Return ``[(transform_chain, variant_payload), ...]`` in send order.

    ``waf_name`` is the already-resolved WAF fingerprint (the caller merges the
    per-request ``waf_info`` with the scanner-level one), so the two WAF-only
    sources below stay gated exactly where they were gated before.
    """
    # Build the variant list.  We combine three sources, in order:
    #   1. The static _DEFAULT_TRANSFORMS list (backwards-compatible,
    #      covers the classic WAF-evasion combos).
    #   2. Context-aware mutations from ctx_mutation.mutate_for_context
    #      (Phase 13b -- picks mutations that actually help in THIS
    #      reflection context, e.g. script_close_tag only in script
    #      contexts, attr_quote_break only in attribute contexts).
    #   3. Multi-encoding chains from multi_encode.all_chain_variants
    #      (Phase 13c -- double-URL + HTML entity + JS unicode chains
    #      that survive deep decode stacks).
    #
    # Each variant is (transform_chain, variant_payload).  We cap the
    # total at effective_max_transforms to bound request count.
    variants: list[tuple[list[str], str]] = []

    # The identity shape was already sent as the first plain marker probe,
    # so the ladder starts at transform set #1 and its own cap shrinks by
    # one: total spend stays at effective_max_transforms.
    remaining_max = max(0, effective_max_transforms - 1)
    # Source 1: static transforms (always included).
    for tset in _DEFAULT_TRANSFORMS[1:1 + remaining_max]:
        variant = marked
        for t in tset:
            variant = transform.apply(t, variant)
        # Phase 353: some families are no-ops on a payload with none of
        # their target characters; sending the identical string twice
        # buys nothing and still costs a request.
        if (os.environ.get("XSS_BUDGET_V2", "1") != "0"
                and any(v == variant for _, v in variants)):
            continue
        variants.append((tset, variant))

    # Source 2: context-aware mutations (Phase 13b).
    # Only add if we have budget left and the context is recognized.
    if len(variants) < remaining_max:
        try:
            ctx_variants = ctx_mut.mutate_for_context(
                marked, context,
                max_variants=max(4, remaining_max - len(variants)))
            for chain, variant in ctx_variants:
                if len(variants) >= remaining_max:
                    break
                # Skip duplicates (same payload already in list).
                if not any(v == variant for _, v in variants):
                    variants.append((chain, variant))
        except Exception as e:
            if verbose:
                _log.debug(f"    [!] ctx_mutation error: {e}")

    # Source 3: multi-encoding chains (Phase 13c).
    # Only add if we have budget left AND a WAF was detected (these
    # chains are most useful when a WAF is decoding specific encodings).
    if len(variants) < remaining_max and waf_name:
        try:
            target_waf = waf_name
            me_variants = me_mod.all_chain_variants(
                marked, context, target_waf,
                max_variants=max(2, remaining_max - len(variants)))
            for name, steps, variant in me_variants:
                if len(variants) >= remaining_max:
                    break
                if not any(v == variant for _, v in variants):
                    variants.append(([f"me:{name}"], variant))
        except Exception as e:
            if verbose:
                _log.debug(f"    [!] multi_encode error: {e}")

    # Source 4: WAF-specific bypass chains (Phase 29-2).
    # These are tested COMBINATIONS of transforms + base payloads that
    # defeat real-world WAFs (Cloudflare, AWS, ModSecurity, etc.).
    # Only injected when a WAF was detected -- otherwise the generic
    # chains from Source 1 already cover the common cases.
    if len(variants) < remaining_max and waf_name:
        try:
            target_waf = waf_name
            waf_chains = bypass_mod.chains_for_waf(target_waf)
            for _waf, base, chain, _why in waf_chains:
                if len(variants) >= remaining_max:
                    break
                # Apply the chain to the MARKED payload (so we can
                # still verify execution via the token).  This lets
                # the WAF-specific base payloads benefit from the
                # verifier's semantic confirmation.
                try:
                    variant = bypass_mod.apply_chain(
                        verifier.mark(base, token), chain)
                except Exception:
                    variant = base
                if not any(v == variant for _, v in variants):
                    variants.append(([f"bp:{target_waf}"], variant))
        except Exception as e:
            if verbose:
                _log.debug(f"    [!] bypass_chain error: {e}")

    # Phase 31: profile-driven transform prioritization.  Stable sort:
    # variants with equal priority keep their original order, so the
    # scan only changes behavior when the reflection profile actually
    # observed character stripping/encoding.
    if transform_priority:
        rank = {name: i for i, name in enumerate(transform_priority)}
        default = len(rank)

        def _prio(tset):
            return min((rank.get(t, default) for t in tset),
                       default=default)

        variants.sort(key=lambda vt: _prio(vt[0]))
    return variants
