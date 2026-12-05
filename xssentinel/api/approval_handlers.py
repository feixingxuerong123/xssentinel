"""REST handlers for the approval queue (Stage A4).

Kept out of ``server.py`` so a new route family does not push that module past
its measured ceiling. Decisions are audit-worthy events, so every transition
is also published on the event bus under the engagement key.
"""
from __future__ import annotations


def list_approvals(ctx, m, body, query):
    from .server import Response

    if not ctx.api_key_valid:
        return Response.error(401, "unauthorized", "missing or invalid API key")
    state = (query.get("state") or [None])[0]
    engagement_id = (query.get("engagement_id") or [None])[0]
    try:
        limit = max(1, min(500, int((query.get("limit") or ["50"])[0])))
    except (TypeError, ValueError):
        limit = 50
    items = ctx.server.approvals.list(
        state=state, engagement_id=engagement_id, limit=limit)
    return Response.json(200, {
        "approvals": [ap.to_dict() for ap in items],
        "total": len(items),
    })


def get_approval(ctx, m, body, query):
    from .server import Response

    if not ctx.api_key_valid:
        return Response.error(401, "unauthorized", "missing or invalid API key")
    ap = ctx.server.approvals.get(m.group("id"))
    if ap is None:
        return Response.error(404, "not_found",
                              f"approval '{m.group('id')}' not found")
    return Response.json(200, ap.to_dict())


def _decide(ctx, m, body, query, state: str):
    from .server import Response

    if not ctx.api_key_valid:
        return Response.error(401, "unauthorized", "missing or invalid API key")
    ap = ctx.server.approvals.decide(m.group("id"), state)
    if ap is None:
        return Response.error(404, "not_found",
                              f"approval '{m.group('id')}' not found")
    events = getattr(ctx.server, "events", None)
    if events is not None:
        events.publish(ap.engagement_id, f"approval.{state}", {
            "approval_id": ap.approval_id,
            "engagement_id": ap.engagement_id,
            "tool": ap.tool,
            "state": ap.state,
        })
    return Response.json(200, ap.to_dict())


def approve_approval(ctx, m, body, query):
    return _decide(ctx, m, body, query, "approved")


def deny_approval(ctx, m, body, query):
    return _decide(ctx, m, body, query, "denied")
