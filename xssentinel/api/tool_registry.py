"""Typed tool catalogue derived from the MCP definitions (Stage A5).

The point is *derivation*. ``mcp_schemas.py`` already owns the input/output
schemas, titles and annotations that MCP clients see. Restating them in a
second YAML/JSON for agents would create exactly the drift Stage A1 fixed for
detection layers (26 vs 56). So this module reads the MCP registry and exposes
a small, machine-first view:

* ``risk`` is derived from the existing hints: a tool that never touches the
  open world and is idempotent is ``read``; everything else is ``active``;
* ``requires_approval`` follows from risk (read tools never ask);
* schemas are the very same dicts MCP validates against.

When the MCP contract changes, this catalogue changes with it. The one thing
that stays deliberately hand-written is the *policy* above, pinned by tests.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .mcp_schemas import (
    _AGENT_TOOL_ANNOTATION_OVERRIDES,
    _AGENT_TOOL_DEFINITIONS,
    _AGENT_TOOL_OUTPUT_SCHEMAS,
    _ASYNC_TOOL_DEFINITIONS,
    _ASYNC_TOOL_OUTPUT_SCHEMAS,
    _TOOL_ANNOTATION_OVERRIDES,
    _TOOL_ANNOTATIONS,
    _TOOL_OUTPUT_SCHEMAS,
    TOOL_DEFINITIONS,
)

__all__ = ["ToolSpec", "all_tool_specs", "tool_catalogue"]


@dataclass(frozen=True)
class ToolSpec:
    """A typed view of one MCP tool, safe to hand to a planner."""

    name: str
    description: str
    risk: str
    requires_approval: bool
    idempotent: bool
    open_world: bool
    modern_only: bool
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    annotations: dict[str, bool]

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "risk": self.risk,
            "requires_approval": self.requires_approval,
            "idempotent": self.idempotent,
            "open_world": self.open_world,
            "modern_only": self.modern_only,
            "input_schema": self.input_schema,
            "output_schema": self.output_schema,
            "annotations": dict(self.annotations),
        }


def _spec_for(definition: dict, modern_only: bool,
              outputs: dict) -> ToolSpec:
    name = definition["name"]
    annotations = dict(_TOOL_ANNOTATIONS)
    annotations.update(_TOOL_ANNOTATION_OVERRIDES.get(name, {}))
    annotations.update(_AGENT_TOOL_ANNOTATION_OVERRIDES.get(name, {}))
    idempotent = bool(annotations.get("idempotentHint", False))
    open_world = bool(annotations.get("openWorldHint", True))
    risk = "read" if (idempotent and not open_world) else "active"
    return ToolSpec(
        name=name,
        description=str(definition.get("description") or ""),
        risk=risk,
        requires_approval=(risk != "read"),
        idempotent=idempotent,
        open_world=open_world,
        modern_only=modern_only,
        input_schema=definition.get("inputSchema") or {},
        output_schema=outputs.get(name) or definition.get("outputSchema") or {},
        annotations=annotations,
    )


def all_tool_specs() -> list[ToolSpec]:
    """Seven legacy tools plus four modern-only tools, in MCP order."""
    specs = [
        _spec_for(d, False, _TOOL_OUTPUT_SCHEMAS)
        for d in TOOL_DEFINITIONS
    ]
    modern = list(_ASYNC_TOOL_DEFINITIONS) + list(_AGENT_TOOL_DEFINITIONS)
    outputs = {**_ASYNC_TOOL_OUTPUT_SCHEMAS, **_AGENT_TOOL_OUTPUT_SCHEMAS}
    specs.extend(_spec_for(d, True, outputs) for d in modern)
    return specs


def tool_catalogue() -> dict:
    """The JSON document served by ``GET /api/v1/tools``."""
    specs = all_tool_specs()
    return {
        "tools": [spec.to_dict() for spec in specs],
        "total": len(specs),
        "policy": {
            "read": "no approval; repeating the call has no additional effect",
            "active": "approval required in assistant mode; sends attack traffic",
            "derived_from": "xssentinel.api.mcp_schemas",
        },
    }
