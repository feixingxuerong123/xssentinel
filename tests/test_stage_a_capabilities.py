"""Stage A1: the capability document is derived, not hand-written.

The bug this pins: ``api/server.py`` carried a 26-entry layer list while
``core/coverage.LAYERS`` had 56, so the desktop console printed "26 个检测层"
next to a scanner that ran 56. The regression test is not "the number is 56"
(that would need editing on every new layer); it is "the API and the registry
are the same list", which stays true as the registry grows.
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

from xssentinel.api.server import StdlibServer, _version_info  # noqa: E402
from xssentinel.core import coverage  # noqa: E402
from xssentinel.core.capabilities import (  # noqa: E402
    capabilities,
    detection_layers,
    feature_flags,
    layer_ids,
)


def _server_source() -> str:
    path = os.path.join(ROOT, "xssentinel", "api", "server.py")
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def test_layer_ids_match_registry_in_order():
    assert layer_ids() == [layer_id for layer_id, _name, _phase in coverage.LAYERS]


def test_layer_records_match_registry():
    records = detection_layers()
    assert [r["id"] for r in records] == layer_ids()
    assert [r["name"] for r in records] == [
        name for _layer_id, name, _phase in coverage.LAYERS
    ]
    assert [r["phase"] for r in records] == [
        phase for _layer_id, _name, phase in coverage.LAYERS
    ]
    assert all(set(r) == {"id", "name", "phase"} for r in records)


def test_layer_ids_are_unique():
    ids = layer_ids()
    assert len(ids) == len(set(ids))


def test_capabilities_counts_follow_the_registry():
    caps = capabilities()
    assert caps["layer_count"] == len(coverage.LAYERS)
    assert len(caps["detection_layers"]) == len(coverage.LAYERS)
    assert len(caps["detection_layer_details"]) == len(coverage.LAYERS)


def test_info_uses_the_same_source_as_capabilities():
    info = _version_info()
    caps = capabilities()
    assert info["detection_layers"] == caps["detection_layers"]
    assert info["detection_layer_details"] == caps["detection_layer_details"]
    assert info["layer_count"] == caps["layer_count"]
    assert info["features"] == caps["features"]


def test_server_has_no_second_layer_list():
    """Source assertion: the old 26-name block must not come back.

    Testing ``_version_info`` alone would not catch a future caller that
    re-declares the list next to it. The repo already uses this shape for
    "one definition, seven call sites" (Phase 421).
    """
    src = _server_source()
    assert "L1_reflected" not in src
    assert "L26_fuzzer" not in src
    assert "from ..core.capabilities import capabilities" in src


def test_feature_flags_are_booleans():
    flags = feature_flags()
    assert flags["mcp"] is True
    assert flags["sse"] is True
    assert flags["persistence"] is True
    assert flags["passive_proxy"] is True
    assert all(isinstance(value, bool) for value in flags.values())


@pytest.fixture
def api_server():
    server = StdlibServer(host="127.0.0.1", port=0)
    server.start_in_thread()
    yield server
    server.shutdown()


def _get_json(server: StdlibServer, path: str) -> dict:
    # http.client, not urllib: urllib honours HTTP_PROXY, and a CI box with a
    # proxy set turns a loopback request into a proxy timeout. The server is
    # the unit under test, not the proxy configuration.
    conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        body = resp.read()
        assert resp.status == 200
        return json.loads(body.decode("utf-8"))
    finally:
        conn.close()


def test_capabilities_endpoint_matches_registry(api_server):
    data = _get_json(api_server, "/api/v1/capabilities")
    assert data["detection_layers"] == layer_ids()
    assert data["layer_count"] == len(coverage.LAYERS)
    assert len(data["detection_layer_details"]) == len(coverage.LAYERS)


def test_info_endpoint_matches_registry(api_server):
    data = _get_json(api_server, "/api/v1/info")
    assert data["detection_layers"] == layer_ids()
    assert data["layer_count"] == len(coverage.LAYERS)
    # The console reads this field to print its layer count.
    assert len(data["detection_layers"]) == len(coverage.LAYERS)
