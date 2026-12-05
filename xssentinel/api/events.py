"""Server-Sent Events for scan jobs (Stage A3).

Why an event plane, not more polling
------------------------------------
The console polled ``GET /api/v1/scans`` every 1.5 s. Polling is acceptable
for a human watching one job; it is wrong for an agent that must know *when*
a state changed, and it cannot express ordering. This module is the smallest
event plane that fixes both: a per-job ring buffer for replay, live queues
for subscribers, and an SSE formatter.

Hard boundaries (stated so callers do not assume more)
------------------------------------------------------
* **In-process only.** The REST service is single-process by design. A
  multi-process deployment needs a broker (Redis/NATS); that is a later
  decision, not a hidden assumption here.
* **Bounded memory.** ``max_events_per_job`` events per job and
  ``queue_size`` per subscriber. A slow subscriber drops its oldest event
  rather than growing without bound; the ring buffer still allows replay by
  id, so a dropped live event is recoverable, not lost.
* **Terminal events end the stream.** ``scan.completed`` / ``scan.failed`` /
  ``scan.cancelled`` close the generator. A reconnect with ``Last-Event-ID``
  replays the buffer and then sees the terminal event again; a state consumer
  that applies events idempotently is unaffected.
* **No authentication here.** The HTTP handler checks the API key and the
  scan exists before it calls :meth:`EventBus.stream`. This module must stay
  usable from tests and from the MCP layer without a server object.
"""
from __future__ import annotations

import json
import queue
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Iterable, Iterator

__all__ = [
    "Event",
    "EventBus",
    "StreamResponse",
    "TERMINAL_EVENTS",
    "format_sse",
]

#: Events that close an SSE stream.  Keep this set in sync with the events
#: ``JobManager`` emits on terminal state transitions.
TERMINAL_EVENTS = frozenset({"scan.completed", "scan.failed", "scan.cancelled"})


@dataclass(frozen=True)
class Event:
    """One immutable event. ``id`` is monotonic per job, starting at 1."""

    id: int
    event: str
    data: dict
    ts: float


def format_sse(event: Event) -> bytes:
    """Render one event in the SSE wire format (UTF-8, one blank line).

    ``ensure_ascii=False`` keeps Chinese finding text readable; ``default=str``
    makes a stray datetime serialisable instead of killing the stream. The
    payload is compact because an agent's context window is a resource.
    """
    payload = json.dumps(
        event.data, ensure_ascii=False, default=str, separators=(",", ":")
    )
    return (
        f"id: {event.id}\n"
        f"event: {event.event}\n"
        f"data: {payload}\n\n"
    ).encode("utf-8")


@dataclass
class Subscription:
    """Replay snapshot plus the live queue, created atomically by subscribe()."""

    replay: list[Event]
    queue: "queue.Queue[Event]"


class EventBus:
    """Thread-safe per-job event fan-out with replay.

    One instance per server. ``publish`` is cheap on the hot path (a lock,
    an append, and non-blocking queue puts); ``stream`` blocks only its own
    SSE handler thread.
    """

    def __init__(
        self,
        max_events_per_job: int = 256,
        queue_size: int = 64,
        heartbeat_s: float = 15.0,
    ) -> None:
        self._max_events = max(1, int(max_events_per_job))
        self._queue_size = max(1, int(queue_size))
        self.heartbeat_s = max(0.05, float(heartbeat_s))
        self._lock = threading.Lock()
        self._seq: dict[str, int] = {}
        self._buffers: dict[str, deque[Event]] = {}
        self._subs: dict[str, set["queue.Queue[Event]"]] = {}

    # -- publish ---------------------------------------------------------
    def publish(self, job_id: str, event: str, data: dict | None = None) -> Event:
        """Append an event and fan it out. Never raises on a full queue."""
        with self._lock:
            seq = self._seq.get(job_id, 0) + 1
            self._seq[job_id] = seq
            ev = Event(id=seq, event=event, data=dict(data or {}), ts=time.time())
            buf = self._buffers.get(job_id)
            if buf is None:
                buf = deque(maxlen=self._max_events)
                self._buffers[job_id] = buf
            buf.append(ev)
            subscribers = list(self._subs.get(job_id, ()))

        for q in subscribers:
            self._offer(q, ev)
        return ev

    def _offer(self, q: "queue.Queue[Event]", ev: Event) -> None:
        """Put without blocking; on overflow drop the oldest, then retry once."""
        try:
            q.put_nowait(ev)
            return
        except queue.Full:
            pass
        try:
            q.get_nowait()
        except queue.Empty:
            pass
        try:
            q.put_nowait(ev)
        except queue.Full:
            # A subscriber that cannot accept even after dropping one event
            # is not reading; dropping the new event is better than blocking
            # the scan worker. Replay remains available.
            pass

    # -- subscribe -------------------------------------------------------
    def subscribe(self, job_id: str, last_event_id: int = 0) -> Subscription:
        """Atomically snapshot replay events and register the live queue.

        The buffer read and the queue registration happen under the same lock
        ``publish`` takes, so there is no gap where an event is neither in
        the replay nor delivered live.
        """
        q: "queue.Queue[Event]" = queue.Queue(maxsize=self._queue_size)
        with self._lock:
            replay = [
                ev for ev in self._buffers.get(job_id, ())
                if ev.id > last_event_id
            ]
            self._subs.setdefault(job_id, set()).add(q)
        return Subscription(replay=replay, queue=q)

    def unsubscribe(self, job_id: str, q: "queue.Queue[Event]") -> None:
        with self._lock:
            subs = self._subs.get(job_id)
            if not subs:
                return
            subs.discard(q)
            if not subs:
                self._subs.pop(job_id, None)

    # -- stream ----------------------------------------------------------
    def stream(
        self,
        job_id: str,
        last_event_id: int = 0,
        heartbeat_s: float | None = None,
    ) -> Iterator[bytes]:
        """Yield SSE frames for one job until a terminal event.

        Heartbeat comments (``: heartbeat\\n\\n``) keep proxies and browsers
        from closing an idle connection; they are comments, not events, so a
        client's ``onmessage`` never sees them.
        """
        hb = self.heartbeat_s if heartbeat_s is None else max(0.05, float(heartbeat_s))
        sub = self.subscribe(job_id, last_event_id)
        try:
            for ev in sub.replay:
                yield format_sse(ev)
                if ev.event in TERMINAL_EVENTS:
                    return
            while True:
                try:
                    ev = sub.queue.get(timeout=hb)
                except queue.Empty:
                    yield b": heartbeat\n\n"
                    continue
                yield format_sse(ev)
                if ev.event in TERMINAL_EVENTS:
                    return
        finally:
            self.unsubscribe(job_id, sub.queue)

    # -- lifecycle -------------------------------------------------------
    def forget(self, job_id: str) -> None:
        """Drop a deleted job's buffer, sequence, and subscribers.

        A stream that is already running will keep heartbeating until its
        client disconnects; that is preferable to injecting a synthetic
        terminal event a state consumer might mistake for a real transition.
        """
        with self._lock:
            self._buffers.pop(job_id, None)
            self._seq.pop(job_id, None)
            self._subs.pop(job_id, None)

    def buffer_size(self, job_id: str) -> int:
        """Test/diagnostic helper: how many events are replayable right now."""
        with self._lock:
            return len(self._buffers.get(job_id, ()))


class StreamResponse:
    """A response whose body is an iterator, not bytes.

    ``server._StdlibHandler`` and the Flask adapter both special-case this
    type. Keeping it in this module means the server does not grow an SSE
    code path for every backend.
    """

    def __init__(
        self,
        status: int = 200,
        body_iter: Iterable[bytes] | None = None,
        headers: dict | None = None,
        content_type: str = "text/event-stream",
    ) -> None:
        self.status = status
        self.body_iter = iter(body_iter or ())
        self.headers = dict(headers or {})
        self.content_type = content_type
        self.headers.setdefault("Content-Type", content_type)


# ---------------------------------------------------------------------------
# HTTP handler (kept here, not in server.py, so the SSE route family does not
# push an already-large module past its measured ceiling). Response and
# JobNotFoundError are imported lazily because server.py imports this module.
# ---------------------------------------------------------------------------
def header_value(headers: dict, name: str) -> str:
    """Case-insensitive header read (``Last-Event-ID`` arrives in any casing)."""
    wanted = name.lower()
    for key, value in (headers or {}).items():
        if str(key).lower() == wanted:
            return str(value or "")
    return ""


def scan_events_handler(ctx, m, body, query):
    """Stream one scan's state transitions as Server-Sent Events.

    ``Last-Event-ID`` (the SSE standard) and ``?last_event_id=`` both replay
    from the ring buffer before switching to live delivery. API-key auth is
    checked like every other handler; a browser ``EventSource`` cannot set
    ``X-API-Key``, so a key-protected deployment needs a fetch-based reader.
    """
    from .jobs import JobNotFoundError
    from .server import Response

    if not ctx.api_key_valid:
        return Response.error(401, "unauthorized", "missing or invalid API key")
    scan_id = m.group("id")
    try:
        ctx.server.job_manager.get(scan_id)
    except JobNotFoundError:
        return Response.error(404, "not_found", f"scan '{scan_id}' not found")
    bus = getattr(ctx.server, "events", None)
    if bus is None:
        return Response.error(503, "events_unavailable",
                              "this server has no event bus configured")
    raw = header_value(ctx.headers, "Last-Event-ID")
    if not raw:
        raw = (query.get("last_event_id") or [""])[0]
    try:
        last_id = max(0, int(raw))
    except (TypeError, ValueError):
        last_id = 0
    return StreamResponse(
        200,
        bus.stream(scan_id, last_event_id=last_id),
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            # nginx buffers proxied responses by default; an SSE stream that
            # arrives in one chunk is a very slow poll, not a stream.
            "X-Accel-Buffering": "no",
        },
    )
