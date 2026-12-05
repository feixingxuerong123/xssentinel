"""REST handlers for engagements (Stage A2).

Kept out of ``api/server.py`` for the same reason report formats got their own
package: a new route family should not push an already-large module past a
ceiling nobody notices. ``Response`` is imported lazily inside each handler
because ``server.py`` imports this module -- a module-level import would be
circular.
"""
from __future__ import annotations

from .jobs import JobState


def create_engagement(ctx, m, body, query):
    from .server import Response

    if not ctx.api_key_valid:
        return Response.error(401, "unauthorized", "missing or invalid API key")
    if not isinstance(body, dict):
        return Response.error(400, "invalid_request",
                              "request body must be a JSON object")
    try:
        eng = ctx.server.engagements.create(
            name=body.get("name"),
            targets=body.get("targets") or [],
            scope=body.get("scope") or {},
            roe=body.get("roe") or {},
            budget=body.get("budget") or {},
            mode=body.get("mode") or "assistant",
        )
    except ValueError as exc:
        return Response.error(400, "invalid_engagement", str(exc))
    return Response.json(201, eng.to_dict())


def list_engagements(ctx, m, body, query):
    from .server import Response

    if not ctx.api_key_valid:
        return Response.error(401, "unauthorized", "missing or invalid API key")
    try:
        limit = max(1, min(500, int((query.get("limit") or ["50"])[0])))
    except (TypeError, ValueError):
        limit = 50
    items = ctx.server.engagements.list(limit=limit)
    return Response.json(200, {
        "engagements": [eng.to_dict() for eng in items],
        "total": len(items),
    })


def get_engagement(ctx, m, body, query):
    from .server import Response

    if not ctx.api_key_valid:
        return Response.error(401, "unauthorized", "missing or invalid API key")
    eng = ctx.server.engagements.get(m.group("id"))
    if eng is None:
        return Response.error(404, "not_found",
                              f"engagement '{m.group('id')}' not found")
    return Response.json(200, eng.to_dict())


def delete_engagement(ctx, m, body, query):
    from .server import Response

    if not ctx.api_key_valid:
        return Response.error(401, "unauthorized", "missing or invalid API key")
    eid = m.group("id")
    if ctx.server.engagements.get(eid) is None:
        return Response.error(404, "not_found", f"engagement '{eid}' not found")
    active = [
        job.scan_id for job in ctx.server.job_manager.list_jobs(limit=500)
        if job.engagement_id == eid and job.state in JobState.ACTIVE
    ]
    if active:
        return Response.error(
            409, "engagement_has_active_scans",
            "cancel or wait for active scans before deleting: "
            + ", ".join(active[:5]))
    ctx.server.engagements.delete(eid)
    return Response.json(200, {"deleted": eid})
