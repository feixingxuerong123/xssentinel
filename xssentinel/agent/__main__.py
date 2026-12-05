"""CLI for the Stage B agent loop: ``python -m xssentinel.agent``.

This is a deliberately small entry point. It wires the pieces that already
exist (Engagement/Scope/RoE, approvals, events, the deterministic Scanner)
into one loop; it does not add a shell, a post-exploitation toolkit, or an
autonomous production scan mode. Default is ``assistant``: active actions
pause for approval before any traffic is sent.
"""
from __future__ import annotations

import argparse
import json
import sys

from ..api.approvals import ApprovalStore
from ..api.engagements import EngagementStore, target_allowed
from ..api.events import EventBus
from .contracts import Budget
from .executor import Executor
from .memory import AgentMemory
from .planner import RulePlanner
from .reflector import Reflector
from .runner import LocalToolRunner, build_local_handlers


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="xssentinel agent",
        description="Run one bounded, evidence-backed agent loop against a target",
    )
    parser.add_argument("--url", help="authorized target URL (required unless --resume)")
    parser.add_argument("--engagement", help="existing engagement id to attach to")
    parser.add_argument("--objective", default="find and verify XSS")
    parser.add_argument("--mode", choices=("assistant", "auto"), default="assistant")
    parser.add_argument("--db", help="SQLite path for memory, engagements and approvals")
    parser.add_argument("--artifacts", help="directory for JSONL replay artifacts")
    parser.add_argument("--approval-id", help="approved id to resume an active action")
    parser.add_argument("--resume", action="store_true",
                        help="continue from the saved checkpoint")
    parser.add_argument("--max-steps", type=int, default=40)
    parser.add_argument("--max-requests", type=int, default=120)
    parser.add_argument("--max-seconds", type=float, default=600.0)
    parser.add_argument("--timeout", type=int, default=15)
    parser.add_argument("--rate-limit", type=float, default=0)
    parser.add_argument("--headless", action="store_true")
    parser.add_argument("--crawl", action="store_true")
    parser.add_argument("--json", action="store_true",
                        help="emit one JSON result document")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.url and not args.resume:
        print("error: --url is required unless --resume is used", file=sys.stderr)
        return 2

    engagements = EngagementStore(args.db)
    approvals = ApprovalStore(args.db)
    memory = AgentMemory(args.db, artifacts_dir=args.artifacts)
    events = EventBus()

    engagement = None
    engagement_id = args.engagement or ""
    if engagement_id:
        engagement = engagements.get(engagement_id)
        if engagement is None:
            print(f"error: engagement {engagement_id!r} not found",
                  file=sys.stderr)
            return 2
    elif args.url:
        engagement = engagements.create(
            name="cli-agent", targets=[args.url], mode=args.mode)
        engagement_id = engagement.engagement_id

    if not engagement_id:
        print("error: no engagement id (pass --engagement with --resume)",
              file=sys.stderr)
        return 2

    url = args.url or ""
    if engagement is not None and url:
        allowed, reason = target_allowed(url, engagement.scope)
        if not allowed:
            print(f"error: target outside engagement scope: {reason}",
                  file=sys.stderr)
            return 2

    runner = LocalToolRunner(build_local_handlers({
        "timeout": args.timeout, "rate_limit": args.rate_limit,
        "headless": args.headless, "crawl": args.crawl,
    }))
    context = {
        "engagement_id": engagement_id,
        "url": url,
        "objective": args.objective,
        "tool_names": sorted(runner.handlers),
        "approval_id": args.approval_id or "",
    }
    plan = None
    if not args.resume:
        try:
            plan = RulePlanner().plan(args.objective, context, memory)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    executor = Executor(
        memory, runner, reflector=Reflector(), events=events,
        approvals=approvals, engagement=engagement)
    result = executor.run(
        plan,
        budget=Budget(max_steps=args.max_steps,
                      max_requests=args.max_requests,
                      max_seconds=args.max_seconds),
        context=context,
        resume=args.resume,
    )

    if args.artifacts:
        try:
            memory.export_jsonl(engagement_id)
        except OSError:
            pass

    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False))
    else:
        print(f"[{result.status}] {result.summary}")
        print(f"  engagement: {engagement_id}")
        if result.findings:
            for finding in result.findings[:20]:
                print(f"  - {finding.get('type', '?')} "
                      f"{finding.get('severity', '?')} "
                      f"{finding.get('url', '')}")
        if result.status == "awaiting_approval":
            print("  approve with POST /api/v1/approvals/{id}/approve "
                  "then rerun with --resume --approval-id <id>")
    return 0 if result.status == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
