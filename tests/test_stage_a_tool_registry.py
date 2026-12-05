"""Stage A5 (first slice): the tool catalogue is derived from MCP, not copied.

The test that matters: adding a tool to ``mcp_schemas.TOOL_DEFINITIONS`` must
make it appear in the REST catalogue without editing this module. That is the
same invariant Stage A1 pinned for detection layers.
"""
from __future__ import annotations

import http.client
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from xssentinel.api.mcp_schemas import (  # noqa: E402
    _AGENT_TOOL_DEFINITIONS,
    _ASYNC_TOOL_DEFINITIONS,
    TOOL_DEFINITIONS,
)
from xssentinel.api.server import StdlibServer  # noqa: E402
from xssentinel.api.tool_registry import all_tool_specs  # noqa: E402


def test_catalogue_matches_mcp_definition_order_and_names():
    expected = [d["name"] for d in TOOL_DEFINITIONS] + [
        d["name"] for d in _ASYNC_TOOL_DEFINITIONS + _AGENT_TOOL_DEFINITIONS
    ]
    assert [spec.name for spec in all_tool_specs()] == expected


def test_catalogue_has_eleven_tools_and_unique_names():
    specs = all_tool_specs()
    assert len(specs) == 11
    assert len({spec.name for spec in specs}) == 11


def test_risk_is_derived_from_hints_not_restated():
    by_name = {spec.name: spec for spec in all_tool_specs()}
    status = by_name["xssentinel_scan_status"]
    assert status.risk == "read"
    assert status.idempotent is True
    assert status.open_world is False
    assert status.requires_approval is False

    agent_status = by_name["xssentinel_agent_status"]
    assert agent_status.risk == "read"
    assert agent_status.requires_approval is False

    scan = by_name["xssentinel_scan"]
    assert scan.risk == "active"
    assert scan.idempotent is False
    assert scan.open_world is True
    assert scan.requires_approval is True
    assert by_name["xssentinel_agent_run"].requires_approval is True


def test_schemas_are_the_mcp_schemas():
    definitions = {d["name"]: d for d in
                   TOOL_DEFINITIONS + _ASYNC_TOOL_DEFINITIONS
                   + _AGENT_TOOL_DEFINITIONS}
    for spec in all_tool_specs():
        assert spec.input_schema == definitions[spec.name]["inputSchema"]
        assert spec.output_schema, f"{spec.name} has no output schema"
        assert spec.output_schema["type"] == "object"


def test_modern_only_flags():
    specs = {spec.name: spec for spec in all_tool_specs()}
    assert specs["xssentinel_scan_async"].modern_only is True
    assert specs["xssentinel_scan_status"].modern_only is True
    assert specs["xssentinel_agent_run"].modern_only is True
    assert specs["xssentinel_agent_status"].modern_only is True
    assert specs["xssentinel_scan"].modern_only is False


def test_annotations_are_complete():
    hints = {"readOnlyHint", "destructiveHint", "openWorldHint",
             "idempotentHint"}
    for spec in all_tool_specs():
        assert hints <= set(spec.annotations)
        assert all(isinstance(v, bool) for v in spec.annotations.values())


def test_registry_source_has_no_copied_tool_names():
    path = os.path.join(ROOT, "xssentinel", "api", "tool_registry.py")
    with open(path, "r", encoding="utf-8") as fh:
        src = fh.read()
    assert '"xssentinel_scan"' not in src
    assert '"xssentinel_scan_status"' not in src


@pytest.fixture
def api_server():
    server = StdlibServer(host="127.0.0.1", port=0)
    server.start_in_thread()
    yield server
    server.shutdown()


def _get(server, path, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
    try:
        conn.request("GET", path, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, json.loads(raw.decode("utf-8")) if raw else {}
    finally:
        conn.close()


def test_rest_tools_endpoint_matches_registry(api_server):
    status, body = _get(api_server, "/api/v1/tools")
    assert status == 200
    assert body["total"] == len(all_tool_specs())
    assert [tool["name"] for tool in body["tools"]] == [
        spec.name for spec in all_tool_specs()
    ]
    assert body["policy"]["derived_from"] == "xssentinel.api.mcp_schemas"


def test_rest_tools_endpoint_requires_key_when_configured():
    server = StdlibServer(host="127.0.0.1", port=0, api_key="k")
    server.start_in_thread()
    try:
        assert _get(server, "/api/v1/tools")[0] == 401
        assert _get(server, "/api/v1/tools", {"X-API-Key": "k"})[0] == 200
    finally:
        server.shutdown()
