"""REST handler for the typed tool catalogue (Stage A5).

Lives outside ``server.py`` for the same reason the engagement handlers do:
a new route family must not push an already-large module past its ceiling.
"""
from __future__ import annotations


def list_tools(ctx, m, body, query):
    from .server import Response
    from .tool_registry import tool_catalogue

    if not ctx.api_key_valid:
        return Response.error(401, "unauthorized", "missing or invalid API key")
    return Response.json(200, tool_catalogue())
