"""Episodic memory and checkpoints for the agent loop (Stage B).

Three tiers, in one small module:

* **working** -- the plan cursor in ``agent_checkpoints`` (survives a restart);
* **episodic** -- actions, observations and audit events (replayable);
* **semantic** -- findings with their evidence, kept alongside the observation
  that produced them so every claim has a parent action.

The JSONL export is a product feature, not a debug dump: a user must be able
to hand a reviewer the exact sequence of actions that led to a finding.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime
from typing import Any

__all__ = ["AgentMemory"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_tasks (
    id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL, goal TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending', parent_id TEXT,
    data TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS agent_actions (
    id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL, tool TEXT NOT NULL,
    data TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS agent_observations (
    id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL, action_id TEXT NOT NULL,
    tool TEXT NOT NULL, ok INTEGER NOT NULL, data TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS agent_findings (
    id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL, action_id TEXT NOT NULL,
    data TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS agent_checkpoints (
    engagement_id TEXT PRIMARY KEY, plan TEXT NOT NULL DEFAULT '{}',
    cursor INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'pending',
    updated_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS agent_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT, engagement_id TEXT NOT NULL,
    event TEXT NOT NULL, data TEXT NOT NULL DEFAULT '{}',
    ts TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_agent_obs_engagement
    ON agent_observations(engagement_id);
CREATE INDEX IF NOT EXISTS idx_agent_audit_engagement
    ON agent_audit(engagement_id);
"""


def _dump(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, default=str, sort_keys=True)


def _stamp() -> str:
    return datetime.now().isoformat(timespec="seconds")


class AgentMemory:
    """Thread-safe agent memory, SQLite-backed when a path is given."""

    def __init__(self, db_path: str | None = None,
                 artifacts_dir: str | None = None) -> None:
        self._lock = threading.RLock()
        self._conn = None
        self._artifacts_dir = artifacts_dir
        self._mem: dict[str, list[dict]] = {
            "tasks": [], "actions": [], "observations": [], "findings": [],
            "audit": [], "checkpoints": [],
        }
        if db_path:
            self._conn = sqlite3.connect(
                db_path, check_same_thread=False, isolation_level=None)
            self._conn.row_factory = sqlite3.Row
            self._conn.executescript(_SCHEMA)
        if artifacts_dir:
            os.makedirs(artifacts_dir, exist_ok=True)

    # -- write -----------------------------------------------------------
    def record_task(self, engagement_id: str, task) -> None:
        with self._lock:
            if self._conn is None:
                self._mem["tasks"].append(task.to_dict())
                return
            self._conn.execute(
                "INSERT OR REPLACE INTO agent_tasks "
                "(id, engagement_id, goal, status, parent_id, data) "
                "VALUES (?,?,?,?,?,?)",
                (task.id, engagement_id, task.goal, task.status,
                 task.parent_id, _dump(task.to_dict())))

    def record_action(self, engagement_id: str, action_id: str, action) -> None:
        with self._lock:
            if self._conn is None:
                self._mem["actions"].append({
                    "id": action_id, "engagement_id": engagement_id,
                    "tool": action.name, **action.to_dict()})
                return
            self._conn.execute(
                "INSERT OR REPLACE INTO agent_actions "
                "(id, engagement_id, tool, data) VALUES (?,?,?,?)",
                (action_id, engagement_id, action.name, _dump(action.to_dict())))

    def record_observation(self, engagement_id: str, observation) -> None:
        with self._lock:
            if self._conn is None:
                self._mem["observations"].append({
                    "engagement_id": engagement_id, **observation.to_dict()})
                return
            self._conn.execute(
                "INSERT OR REPLACE INTO agent_observations "
                "(id, engagement_id, action_id, tool, ok, data) "
                "VALUES (?,?,?,?,?,?)",
                (observation.action_id, engagement_id,
                 observation.action_id, observation.tool,
                 int(bool(observation.ok)), _dump(observation.to_dict())))

    def add_finding(self, engagement_id: str, action_id: str,
                    finding: dict) -> None:
        fid = finding.get("id") or f"find_{len(self.findings(engagement_id)) + 1}"
        with self._lock:
            if self._conn is None:
                # Same shape as the SQLite reader: the finding itself, with
                # provenance added only when the caller did not supply it.
                stored = dict(finding)
                stored.setdefault("id", fid)
                stored["engagement_id"] = engagement_id
                stored["action_id"] = action_id
                self._mem["findings"].append(stored)
                return
            self._conn.execute(
                "INSERT OR REPLACE INTO agent_findings "
                "(id, engagement_id, action_id, data) VALUES (?,?,?,?)",
                (fid, engagement_id, action_id, _dump(finding)))

    def save_checkpoint(self, engagement_id: str, plan: dict,
                        cursor: int, status: str) -> None:
        with self._lock:
            if self._conn is None:
                self._mem["checkpoints"] = [
                    cp for cp in self._mem["checkpoints"]
                    if cp.get("engagement_id") != engagement_id]
                self._mem["checkpoints"].append({
                    "engagement_id": engagement_id, "plan": plan,
                    "cursor": cursor, "status": status,
                    "updated_at": _stamp()})
                return
            self._conn.execute(
                "INSERT OR REPLACE INTO agent_checkpoints "
                "(engagement_id, plan, cursor, status, updated_at) "
                "VALUES (?,?,?,?,?)",
                (engagement_id, _dump(plan), cursor, status, _stamp()))

    def audit(self, engagement_id: str, event: str, data: dict | None = None) -> None:
        with self._lock:
            if self._conn is None:
                self._mem["audit"].append({
                    "engagement_id": engagement_id, "event": event,
                    "data": data or {}, "ts": _stamp()})
                return
            self._conn.execute(
                "INSERT INTO agent_audit "
                "(engagement_id, event, data, ts) VALUES (?,?,?,?)",
                (engagement_id, event, _dump(data or {}), _stamp()))

    # -- read ------------------------------------------------------------
    def load_checkpoint(self, engagement_id: str) -> dict | None:
        with self._lock:
            if self._conn is None:
                for cp in self._mem["checkpoints"]:
                    if cp.get("engagement_id") == engagement_id:
                        return dict(cp)
                return None
            row = self._conn.execute(
                "SELECT * FROM agent_checkpoints WHERE engagement_id = ?",
                (engagement_id,)).fetchone()
            if row is None:
                return None
            d = dict(row)
            d["plan"] = json.loads(d["plan"] or "{}")
            return d

    def observations(self, engagement_id: str) -> list[dict]:
        with self._lock:
            if self._conn is None:
                return [dict(o) for o in self._mem["observations"]
                        if o.get("engagement_id") == engagement_id]
            rows = self._conn.execute(
                "SELECT data FROM agent_observations WHERE engagement_id = ?",
                (engagement_id,)).fetchall()
            return [json.loads(r["data"]) for r in rows]

    def findings(self, engagement_id: str) -> list[dict]:
        with self._lock:
            if self._conn is None:
                # Strip the routing columns so this matches the SQLite
                # reader, which returns only the stored finding JSON.
                return [
                    {k: v for k, v in f.items()
                     if k != "engagement_id"}
                    for f in self._mem["findings"]
                    if f.get("engagement_id") == engagement_id]
            rows = self._conn.execute(
                "SELECT id, action_id, data FROM agent_findings "
                "WHERE engagement_id = ?", (engagement_id,)).fetchall()
            result = []
            for row in rows:
                item = json.loads(row["data"])
                item.setdefault("id", row["id"])
                item.setdefault("action_id", row["action_id"])
                result.append(item)
            return result

    def events(self, engagement_id: str) -> list[dict]:
        with self._lock:
            if self._conn is None:
                return [dict(e) for e in self._mem["audit"]
                        if e.get("engagement_id") == engagement_id]
            rows = self._conn.execute(
                "SELECT event, data, ts FROM agent_audit "
                "WHERE engagement_id = ? ORDER BY id", (engagement_id,)
            ).fetchall()
            return [{"event": r["event"], "data": json.loads(r["data"]),
                     "ts": r["ts"]} for r in rows]

    def export_jsonl(self, engagement_id: str, path: str | None = None) -> str:
        """Write one replayable JSONL artifact; returns the path used."""
        if path is None:
            if not self._artifacts_dir:
                raise ValueError("artifacts_dir is required when path is omitted")
            path = os.path.join(self._artifacts_dir,
                                f"agent-{engagement_id}.jsonl")
        records = []
        for item in self.events(engagement_id):
            records.append({"kind": "event", **item})
        for item in self.observations(engagement_id):
            records.append({"kind": "observation", **item})
        for item in self.findings(engagement_id):
            records.append({"kind": "finding", **item})
        with open(path, "w", encoding="utf-8") as fh:
            for record in records:
                fh.write(_dump(record) + "\n")
        return path

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None
