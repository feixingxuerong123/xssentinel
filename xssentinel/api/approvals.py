"""Approval queue and policy (Stage A4).

An autonomous tool needs two answers before it acts: "is this in scope?"
(Stage A2) and "does a human need to say yes?". This module answers the second
one. The policy is deliberately tiny:

* a tool forbidden by RoE -> ``deny`` (no approval can override it);
* an engagement in ``auto`` mode -> ``auto``;
* a tool the typed catalogue marks as read-only -> ``auto``;
* everything else (i.e. anything that sends attack traffic) -> ``ask``.

Only digests of arguments are stored. An approval row outlives the request and
often travels in reports/backups; copying headers/cookies into it would be a
standing credential leak.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime

__all__ = ["Approval", "ApprovalPolicy", "ApprovalStore", "POLICY", "digest_args"]


def digest_args(args: dict | None) -> str:
    """Stable SHA-256 of the action arguments; never stores the arguments."""
    try:
        payload = json.dumps(
            args or {}, sort_keys=True, ensure_ascii=False, default=str,
            separators=(",", ":"),
        )
    except (TypeError, ValueError):
        payload = repr(args)
    return hashlib.sha256(payload.encode("utf-8", "replace")).hexdigest()


@dataclass
class Approval:
    approval_id: str
    engagement_id: str
    tool: str
    risk: str
    reason: str
    args_digest: str
    state: str = "pending"
    requested_at: str = ""
    decided_at: str | None = None
    decided_by: str | None = None

    def to_dict(self) -> dict:
        return {
            "approval_id": self.approval_id,
            "engagement_id": self.engagement_id,
            "tool": self.tool,
            "risk": self.risk,
            "reason": self.reason,
            "args_digest": self.args_digest,
            "state": self.state,
            "requested_at": self.requested_at,
            "decided_at": self.decided_at,
            "decided_by": self.decided_by,
        }


_SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
    approval_id   TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    tool          TEXT NOT NULL,
    risk          TEXT NOT NULL,
    reason        TEXT NOT NULL DEFAULT '',
    args_digest   TEXT NOT NULL DEFAULT '',
    state         TEXT NOT NULL DEFAULT 'pending',
    requested_at  TEXT NOT NULL DEFAULT '',
    decided_at    TEXT,
    decided_by    TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_state ON approvals(state);
CREATE INDEX IF NOT EXISTS idx_approvals_engagement ON approvals(engagement_id);
"""


class ApprovalStore:
    """Thread-safe approval registry, in-memory or SQLite-backed."""

    def __init__(self, db_path: str | None = None) -> None:
        self._lock = threading.RLock()
        self._mem: dict[str, Approval] = {}
        self._conn = None
        if db_path:
            self._conn = sqlite3.connect(
                db_path, check_same_thread=False, isolation_level=None)
            self._conn.row_factory = sqlite3.Row
            self._conn.executescript(_SCHEMA)

    def create(self, engagement_id: str, tool: str, risk: str,
               reason: str, args: dict | None = None) -> Approval:
        ap = Approval(
            approval_id="apr_" + secrets.token_hex(8),
            engagement_id=engagement_id,
            tool=tool,
            risk=risk,
            reason=str(reason or "")[:500],
            args_digest=digest_args(args),
            requested_at=datetime.now().isoformat(timespec="seconds"),
        )
        with self._lock:
            self._save(ap)
        return ap

    def _save(self, ap: Approval) -> None:
        if self._conn is None:
            self._mem[ap.approval_id] = ap
            return
        self._conn.execute(
            """INSERT OR REPLACE INTO approvals
               (approval_id, engagement_id, tool, risk, reason, args_digest,
                state, requested_at, decided_at, decided_by)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (ap.approval_id, ap.engagement_id, ap.tool, ap.risk,
             ap.reason, ap.args_digest, ap.state, ap.requested_at,
             ap.decided_at, ap.decided_by),
        )

    def get(self, approval_id: str) -> Approval | None:
        with self._lock:
            if self._conn is None:
                return self._mem.get(approval_id)
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?",
                (approval_id,)).fetchone()
            return Approval(**dict(row)) if row else None

    def list(self, state: str | None = None,
             engagement_id: str | None = None, limit: int = 50) -> list[Approval]:
        with self._lock:
            if self._conn is None:
                items = list(self._mem.values())
            else:
                sql = "SELECT * FROM approvals"
                clauses, params = [], []
                if state:
                    clauses.append("state = ?")
                    params.append(state)
                if engagement_id:
                    clauses.append("engagement_id = ?")
                    params.append(engagement_id)
                if clauses:
                    sql += " WHERE " + " AND ".join(clauses)
                sql += " ORDER BY requested_at DESC LIMIT ?"
                params.append(limit)
                items = [Approval(**dict(row)) for row in
                         self._conn.execute(sql, tuple(params)).fetchall()]
        if state:
            items = [ap for ap in items if ap.state == state]
        if engagement_id:
            items = [ap for ap in items if ap.engagement_id == engagement_id]
        items.sort(key=lambda ap: ap.requested_at, reverse=True)
        return items[:limit]

    def decide(self, approval_id: str, state: str,
               decided_by: str = "operator") -> Approval | None:
        """Transition pending -> approved/denied. Idempotent on non-pending."""
        if state not in ("approved", "denied"):
            raise ValueError("state must be 'approved' or 'denied'")
        with self._lock:
            ap = self.get(approval_id)
            if ap is None or ap.state != "pending":
                return ap
            ap.state = state
            ap.decided_at = datetime.now().isoformat(timespec="seconds")
            ap.decided_by = decided_by
            self._save(ap)
            return ap

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None


class ApprovalPolicy:
    """Small, testable decision function. No hidden state, no model call."""

    def decide(self, tool: str, engagement) -> str:
        from .tool_registry import all_tool_specs

        forbidden = set(
            (engagement.roe or {}).get("forbidden_actions") or [])
        if tool in forbidden:
            return "deny"
        if engagement.mode == "auto":
            return "auto"
        spec = next((s for s in all_tool_specs() if s.name == tool), None)
        if spec is not None and not spec.requires_approval:
            return "auto"
        return "ask"


POLICY = ApprovalPolicy()
