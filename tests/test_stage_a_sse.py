"""Stage A3: the per-scan event plane and its SSE route.

What is pinned here
-------------------
* EventBus ordering, replay, bounded buffers, heartbeat, terminal close.
* JobManager emits the lifecycle events (created/running/completed/failed/
  cancelled) without changing any existing state semantics.
* The HTTP route actually streams: headers, replay, live event, close.
* Auth and 404 behave like every other scan route.

The tests use only the stdlib (``http.client`` for line-by-line SSE reads),
matching the zero-dependency constraint of the server itself.
"""
from __future__ import annotations

import http.client
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from xssentinel.api.events import (  # noqa: E402
    EventBus,
    StreamResponse,
    format_sse,
)
from xssentinel.api.jobs import JobManager  # noqa: E402
from xssentinel.api.server import StdlibServer  # noqa: E402


# ---------------------------------------------------------------------------
# EventBus unit tests
# ---------------------------------------------------------------------------
def test_publish_assigns_monotonic_ids_per_job():
    bus = EventBus()
    first = bus.publish("job-a", "scan.created", {"n": 1})
    second = bus.publish("job-a", "scan.running")
    other = bus.publish("job-b", "scan.created")
    assert (first.id, second.id) == (1, 2)
    assert other.id == 1  # ids are per job, not global


def test_subscribe_replays_then_delivers_live():
    bus = EventBus()
    bus.publish("job", "scan.created", {"n": 1})
    sub = bus.subscribe("job")
    assert [ev.event for ev in sub.replay] == ["scan.created"]
    bus.publish("job", "scan.running")
    live = sub.queue.get(timeout=1)
    assert live.event == "scan.running"
    assert live.id == 2


def test_last_event_id_skips_already_seen_events():
    bus = EventBus()
    for _ in range(3):
        bus.publish("job", "scan.progress")
    sub = bus.subscribe("job", last_event_id=1)
    assert [ev.id for ev in sub.replay] == [2, 3]


def test_ring_buffer_is_bounded_and_keeps_the_newest():
    bus = EventBus(max_events_per_job=2)
    for i in range(5):
        bus.publish("job", "scan.progress", {"i": i})
    assert bus.buffer_size("job") == 2
    sub = bus.subscribe("job")
    assert [ev.id for ev in sub.replay] == [4, 5]


def test_stream_formats_sse_and_stops_at_terminal_event():
    bus = EventBus(heartbeat_s=0.05)
    bus.publish("job", "scan.created")
    bus.publish("job", "scan.completed", {"finding_count": 0})
    text = b"".join(bus.stream("job")).decode("utf-8")
    assert "event: scan.created" in text
    assert "event: scan.completed" in text
    assert text.endswith("\n\n")
    # The stream ended on the terminal event, not on the heartbeat timeout.
    assert "heartbeat" not in text


def test_stream_emits_heartbeat_when_idle():
    bus = EventBus(heartbeat_s=0.05)
    gen = bus.stream("job")
    try:
        assert next(gen) == b": heartbeat\n\n"
    finally:
        gen.close()


def test_format_sse_is_utf8_and_keeps_chinese_text():
    bus = EventBus()
    ev = bus.publish("job", "scan.failed", {"error": "目标不可达"})
    wire = format_sse(ev)
    assert "目标不可达" in wire.decode("utf-8")
    assert wire.startswith(f"id: {ev.id}\n".encode("utf-8"))


def test_forget_drops_the_buffer():
    bus = EventBus()
    bus.publish("job", "scan.created")
    bus.forget("job")
    assert bus.buffer_size("job") == 0
    assert bus.subscribe("job").replay == []


def test_stream_response_carries_event_stream_content_type():
    resp = StreamResponse(body_iter=iter([b": ping\n\n"]))
    assert resp.content_type == "text/event-stream"
    assert resp.headers["Content-Type"] == "text/event-stream"


# ---------------------------------------------------------------------------
# JobManager integration
# ---------------------------------------------------------------------------
def test_job_manager_emits_lifecycle_events():
    bus = EventBus()
    mgr = JobManager(events=bus)
    job = mgr.create("http://example.com/search")
    mgr.mark_running(job.scan_id)
    mgr.mark_completed(job.scan_id, findings=[], requests_made=7)

    events = list(bus.subscribe(job.scan_id).replay)
    assert [ev.event for ev in events] == [
        "scan.created", "scan.running", "scan.completed",
    ]
    assert events[1].data["state"] == "running"
    assert events[2].data["requests_made"] == 7
    assert events[2].data["finding_count"] == 0


def test_job_manager_emits_failed_with_error():
    bus = EventBus()
    mgr = JobManager(events=bus)
    job = mgr.create("http://example.com/")
    mgr.mark_running(job.scan_id)
    mgr.mark_failed(job.scan_id, "connection refused")

    last = bus.subscribe(job.scan_id).replay[-1]
    assert last.event == "scan.failed"
    assert last.data["error"] == "connection refused"


def test_cancel_emits_requested_then_cancelled():
    bus = EventBus()
    mgr = JobManager(events=bus)
    job = mgr.create("http://example.com/")
    assert mgr.request_cancel(job.scan_id) is True
    mgr.mark_completed(job.scan_id, findings=[])

    events = [ev.event for ev in bus.subscribe(job.scan_id).replay]
    assert events == [
        "scan.created", "scan.cancel_requested", "scan.cancelled",
    ]


def test_job_manager_without_events_is_unchanged():
    """The default path (MCP async jobs, unit tests) must stay silent."""
    mgr = JobManager()
    job = mgr.create("http://example.com/")
    mgr.mark_running(job.scan_id)
    mgr.mark_completed(job.scan_id, findings=[])
    assert mgr.get(job.scan_id).state == "completed"


# ---------------------------------------------------------------------------
# HTTP integration
# ---------------------------------------------------------------------------
@pytest.fixture
def api_server():
    server = StdlibServer(host="127.0.0.1", port=0)
    server.start_in_thread()
    yield server
    server.shutdown()


def _read_event(resp) -> str:
    """Read one SSE frame (lines until the blank separator)."""
    lines: list[bytes] = []
    while True:
        line = resp.readline()
        if not line:
            raise AssertionError("stream closed before a full event arrived")
        if line in (b"\n", b"\r\n"):
            if lines:
                return b"".join(lines).decode("utf-8")
            continue
        lines.append(line)


def _open_events(server: StdlibServer, scan_id: str, last_event_id: int | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=5)
    headers = {"Accept": "text/event-stream"}
    if last_event_id is not None:
        headers["Last-Event-ID"] = str(last_event_id)
    conn.request("GET", f"/api/v1/scans/{scan_id}/events", headers=headers)
    return conn, conn.getresponse()


def test_sse_route_streams_replay_then_live_then_terminal(api_server):
    job = api_server.job_manager.create("http://example.com/search")
    conn, resp = _open_events(api_server, job.scan_id)
    try:
        assert resp.status == 200
        assert resp.getheader("Content-Type").startswith("text/event-stream")
        assert resp.getheader("Cache-Control") == "no-cache"

        first = _read_event(resp)
        assert "event: scan.created" in first

        api_server.job_manager.mark_running(job.scan_id)
        second = _read_event(resp)
        assert "event: scan.running" in second

        api_server.job_manager.mark_completed(
            job.scan_id, findings=[], requests_made=3)
        third = _read_event(resp)
        assert "event: scan.completed" in third
        assert '"requests_made":3' in third
    finally:
        conn.close()


def test_sse_last_event_id_replays_only_newer(api_server):
    job = api_server.job_manager.create("http://example.com/")
    api_server.job_manager.mark_running(job.scan_id)
    api_server.job_manager.mark_completed(job.scan_id, findings=[])

    # Events 1=created, 2=running, 3=completed. Ask from 1.
    conn, resp = _open_events(api_server, job.scan_id, last_event_id=1)
    try:
        assert "event: scan.running" in _read_event(resp)
        assert "event: scan.completed" in _read_event(resp)
    finally:
        conn.close()


def _status(server: StdlibServer, path: str) -> int:
    """Status via http.client -- urllib would honour HTTP_PROXY on loopback."""
    conn = http.client.HTTPConnection("127.0.0.1", server.port, timeout=5)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        resp.read()
        return resp.status
    finally:
        conn.close()


def test_sse_unknown_scan_is_404(api_server):
    assert _status(api_server, "/api/v1/scans/scan_missing/events") == 404


def test_sse_requires_api_key_when_configured():
    server = StdlibServer(host="127.0.0.1", port=0, api_key="k")
    server.start_in_thread()
    try:
        job = server.job_manager.create("http://example.com/")
        assert _status(server, f"/api/v1/scans/{job.scan_id}/events") == 401
    finally:
        server.shutdown()


def test_events_route_is_registered():
    from xssentinel.api.server import _match_route
    handler, match = _match_route("GET", "/api/v1/scans/scan_x/events")
    assert handler is not None
    assert match.group("id") == "scan_x"
