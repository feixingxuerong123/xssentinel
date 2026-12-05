"""Engagement, Scope and RoE objects (Stage A2).

Why an engagement object
------------------------
A scan is a technical action; a penetration test is a bounded engagement.
Today the REST service has only ``scan``: every call is independent, and
"is this target in scope?" is answered (at best) by the MCP allowlist. An
agent that chains tools needs a single object that carries the target list,
the machine-readable rules of engagement, the budget, and the scans that
belong to the work -- otherwise scope becomes a convention in the model's
prompt, which is not a control.

What is enforced here (and what is not)
---------------------------------------
* **Enforced at scan creation**: host/path scope and RoE action/time gates.
  A denied target produces zero requests: the check runs before JobManager
  ever creates a job.
* **Not enforced here**: DNS rebinding, redirects to a new host, rate limits
  across concurrent jobs, and payload-level danger classification. The
  existing ``core/egress.py`` and ``Requester`` handle the first two for a
  single request; a global budget is a later stage. This module does not
  pretend otherwise.
* **Host matching is string-based** and supports exact hosts and ``*.suffix``
  wildcards. It deliberately does not resolve DNS -- resolution results are
  attacker-controlled and belong in the egress layer.
"""
from __future__ import annotations

import json
import secrets
import sqlite3
import threading
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import urlparse

__all__ = [
    "Engagement",
    "EngagementStore",
    "action_allowed",
    "normalize_roe",
    "normalize_scope",
    "target_allowed",
]


# ---------------------------------------------------------------------------
# Value objects
# ---------------------------------------------------------------------------
@dataclass
class Engagement:
    """One bounded piece of authorized work; the aggregate root for scans."""

    engagement_id: str
    name: str
    targets: list[str] = field(default_factory=list)
    scope: dict[str, Any] = field(default_factory=dict)
    roe: dict[str, Any] = field(default_factory=dict)
    budget: dict[str, Any] = field(default_factory=dict)
    mode: str = "assistant"
    status: str = "active"
    scan_ids: list[str] = field(default_factory=list)
    created_at: str = ""

    def to_dict(self) -> dict:
        return {
            "engagement_id": self.engagement_id,
            "name": self.name,
            "targets": list(self.targets),
            "scope": dict(self.scope),
            "roe": dict(self.roe),
            "budget": dict(self.budget),
            "mode": self.mode,
            "status": self.status,
            "scan_ids": list(self.scan_ids),
            "created_at": self.created_at,
        }


def _string_list(value: Any, what: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{what} must be a string or a list of strings")
    return [str(item).strip() for item in value if str(item).strip()]


def normalize_scope(raw: Any) -> dict:
    """Validate and canonicalise a scope document.

    ``allow_hosts`` empty means "no host restriction" -- that is the current
    product behaviour and must stay compatible with callers that create an
    engagement without a scope. A non-empty allowlist is deny-by-default.
    """
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("scope must be an object")
    hosts = [
        host.lower().rstrip(".")
        for host in _string_list(raw.get("allow_hosts"), "scope.allow_hosts")
    ]
    deny = [
        host.lower().rstrip(".")
        for host in _string_list(raw.get("deny_hosts"), "scope.deny_hosts")
    ]
    try:
        max_rps = float(raw.get("max_rps", 0) or 0)
    except (TypeError, ValueError):
        raise ValueError("scope.max_rps must be a number")
    if max_rps < 0:
        raise ValueError("scope.max_rps must be non-negative")
    return {
        "allow_hosts": hosts,
        "deny_hosts": deny,
        "allow_paths": _string_list(raw.get("allow_paths"), "scope.allow_paths"),
        "max_rps": max_rps,
    }


def normalize_roe(raw: Any) -> dict:
    """Validate and canonicalise a rules-of-engagement document.

    ``allowed_hours`` is a list of ``[start, end]`` hour pairs (0-23,
    inclusive); empty means "any time". ``forbidden_actions`` is a list of
    lowercase action tags; ``scan``, ``exploit`` and ``post_exploit`` are the
    tags the current executor understands.
    """
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("roe must be an object")
    hours_raw = raw.get("allowed_hours") or []
    if not isinstance(hours_raw, (list, tuple)):
        raise ValueError("roe.allowed_hours must be a list of [start, end] pairs")
    hours: list[tuple[int, int]] = []
    for pair in hours_raw:
        if (not isinstance(pair, (list, tuple)) or len(pair) != 2):
            raise ValueError("roe.allowed_hours entries must be [start, end]")
        try:
            start, end = int(pair[0]), int(pair[1])
        except (TypeError, ValueError):
            raise ValueError("roe.allowed_hours entries must be integers")
        if not (0 <= start <= 23 and 0 <= end <= 23) or start > end:
            raise ValueError("roe.allowed_hours pairs must satisfy 0 <= start <= end <= 23")
        hours.append((start, end))
    return {
        "allowed_hours": [list(pair) for pair in hours],
        "forbidden_actions": [
            a.lower() for a in _string_list(raw.get("forbidden_actions"),
                                            "roe.forbidden_actions")
        ],
        "data_handling": str(raw.get("data_handling") or ""),
        "notes": str(raw.get("notes") or ""),
    }


def _host_matches(host: str, patterns: list[str]) -> bool:
    for pattern in patterns:
        if pattern == "*":
            return True
        if pattern.startswith("*."):
            suffix = pattern[1:]            # ".example.com"
            # Subdomains only: "*.example.com" must NOT silently include the
            # apex "example.com". Least privilege is the safe default.
            if host.endswith(suffix):
                return True
        elif host == pattern:
            return True
    return False


def target_allowed(url: str, scope: Any) -> tuple[bool, str]:
    """Check one URL against a scope. Returns ``(allowed, reason)``.

    Used at scan creation, before any request is issued. A denial must mean
    zero traffic, not "traffic was sent and the finding was hidden".
    """
    raw = str(url or "").strip()
    if not raw:
        return False, "empty target url"
    if "://" not in raw:
        return False, "target must include a scheme (http:// or https://)"
    try:
        parsed = urlparse(raw)
        host = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return False, "invalid target url"
    if not host or any(ch.isspace() for ch in host):
        return False, "target has no valid host"
    try:
        scope_norm = normalize_scope(scope)
    except ValueError as exc:
        return False, f"invalid scope: {exc}"
    if _host_matches(host, scope_norm["deny_hosts"]):
        return False, f"host {host!r} is in deny_hosts"
    allow = scope_norm["allow_hosts"]
    if allow and not _host_matches(host, allow):
        return False, f"host {host!r} is outside allow_hosts"
    paths = scope_norm["allow_paths"]
    if paths and not any(parsed.path.startswith(prefix) for prefix in paths):
        return False, f"path {parsed.path!r} is outside allow_paths"
    return True, ""


def action_allowed(roe: Any, action: str, now: datetime | None = None) -> tuple[bool, str]:
    """Check one action tag against RoE. Returns ``(allowed, reason)``."""
    try:
        roe_norm = normalize_roe(roe)
    except ValueError as exc:
        return False, f"invalid roe: {exc}"
    tag = str(action or "").lower()
    if tag in roe_norm["forbidden_actions"]:
        return False, f"action {tag!r} is forbidden by RoE"
    hours = roe_norm["allowed_hours"]
    if hours:
        hour = (now or datetime.now()).hour
        if not any(int(start) <= hour <= int(end) for start, end in hours):
            return False, f"hour {hour} is outside allowed_hours"
    return True, ""


# ---------------------------------------------------------------------------
# Store
# ---------------------------------------------------------------------------
_SCHEMA = """
CREATE TABLE IF NOT EXISTS engagements (
    engagement_id TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    targets       TEXT NOT NULL DEFAULT '[]',
    scope         TEXT NOT NULL DEFAULT '{}',
    roe           TEXT NOT NULL DEFAULT '{}',
    budget        TEXT NOT NULL DEFAULT '{}',
    mode          TEXT NOT NULL DEFAULT 'assistant',
    status        TEXT NOT NULL DEFAULT 'active',
    scan_ids      TEXT NOT NULL DEFAULT '[]',
    created_at    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_engagements_status ON engagements(status);
"""


class EngagementStore:
    """Thread-safe engagement registry, in-memory or SQLite-backed.

    Same shape as ``SqliteJobStore``: the in-memory dict is not used when a
    path is given; SQLite is the single source of truth. One file can hold
    both tables (jobs and engagements) -- they are opened as separate
    connections, which SQLite supports.
    """

    def __init__(self, db_path: str | None = None) -> None:
        self._lock = threading.RLock()
        self._mem: dict[str, Engagement] = {}
        self._conn = None
        if db_path:
            self._conn = sqlite3.connect(
                db_path, check_same_thread=False, isolation_level=None)
            self._conn.row_factory = sqlite3.Row
            self._conn.executescript(_SCHEMA)

    # -- helpers ---------------------------------------------------------
    @staticmethod
    def _from_row(row: sqlite3.Row) -> Engagement:
        data = dict(row)
        for key in ("targets", "scan_ids"):
            value = data.get(key)
            if isinstance(value, str):
                try:
                    data[key] = json.loads(value)
                except (json.JSONDecodeError, TypeError):
                    data[key] = []
        for key in ("scope", "roe", "budget"):
            value = data.get(key)
            if isinstance(value, str):
                try:
                    data[key] = json.loads(value)
                except (json.JSONDecodeError, TypeError):
                    data[key] = {}
        return Engagement(
            engagement_id=data["engagement_id"],
            name=data.get("name", ""),
            targets=data.get("targets") or [],
            scope=data.get("scope") or {},
            roe=data.get("roe") or {},
            budget=data.get("budget") or {},
            mode=data.get("mode", "assistant"),
            status=data.get("status", "active"),
            scan_ids=data.get("scan_ids") or [],
            created_at=data.get("created_at", ""),
        )

    def _save(self, eng: Engagement) -> None:
        if self._conn is None:
            self._mem[eng.engagement_id] = eng
            return
        self._conn.execute(
            """INSERT OR REPLACE INTO engagements
               (engagement_id, name, targets, scope, roe, budget, mode,
                status, scan_ids, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (
                eng.engagement_id, eng.name,
                json.dumps(eng.targets, ensure_ascii=False),
                json.dumps(eng.scope, ensure_ascii=False),
                json.dumps(eng.roe, ensure_ascii=False),
                json.dumps(eng.budget, ensure_ascii=False),
                eng.mode, eng.status,
                json.dumps(eng.scan_ids, ensure_ascii=False),
                eng.created_at,
            ),
        )

    # -- public API ------------------------------------------------------
    def create(
        self,
        name: str,
        targets: list[str] | None = None,
        scope: dict | None = None,
        roe: dict | None = None,
        budget: dict | None = None,
        mode: str = "assistant",
    ) -> Engagement:
        name = str(name or "").strip()
        if not name:
            raise ValueError("engagement name is required")
        if mode not in ("assistant", "auto"):
            raise ValueError("mode must be 'assistant' or 'auto'")
        eng = Engagement(
            engagement_id="eng_" + secrets.token_hex(8),
            name=name,
            targets=_string_list(targets, "targets"),
            scope=normalize_scope(scope),
            roe=normalize_roe(roe),
            budget=dict(budget or {}),
            mode=mode,
            created_at=datetime.now().isoformat(timespec="seconds"),
        )
        with self._lock:
            self._save(eng)
        return eng

    def get(self, engagement_id: str) -> Engagement | None:
        with self._lock:
            if self._conn is None:
                return self._mem.get(engagement_id)
            row = self._conn.execute(
                "SELECT * FROM engagements WHERE engagement_id = ?",
                (engagement_id,)).fetchone()
            return self._from_row(row) if row else None

    def list(self, limit: int = 50) -> list[Engagement]:
        with self._lock:
            if self._conn is None:
                items = list(self._mem.values())
            else:
                items = [self._from_row(r) for r in self._conn.execute(
                    "SELECT * FROM engagements ORDER BY created_at DESC LIMIT ?",
                    (limit,)).fetchall()]
        items.sort(key=lambda e: e.created_at, reverse=True)
        return items[:limit]

    def delete(self, engagement_id: str) -> bool:
        with self._lock:
            if self._conn is None:
                return self._mem.pop(engagement_id, None) is not None
            cur = self._conn.execute(
                "DELETE FROM engagements WHERE engagement_id = ?",
                (engagement_id,))
            return cur.rowcount > 0

    def add_scan(self, engagement_id: str, scan_id: str) -> bool:
        """Attach a scan id; returns False when the engagement is missing."""
        with self._lock:
            eng = self.get(engagement_id)
            if eng is None:
                return False
            if scan_id not in eng.scan_ids:
                eng.scan_ids.append(scan_id)
            self._save(eng)
            return True

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None
