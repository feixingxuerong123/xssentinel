#!/usr/bin/env python3
"""Phase 409: reproduce the full-gate misses one case at a time.

No product changes and no retry amplification.  Each named case is evaluated
once through the real ``evaluate_case`` against the measured tree.  Expected
verdict comes from the manifest ground_truth, not a hand-written list, so a
"clean" repro means the case matched its declared label -- not that someone
edited the expectation.

Usage:
  python dev/phase409_gate_repros.py --tree b03ce6b \
      --cases "sync:pos-blind-01,async:pos-blind-01,async:pos-tb-01" \
      --out benchmark/results/phase409_gate_repros_20261201.json
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "benchmark"))
os.environ["NO_PROXY"] = "127.0.0.1,localhost,sub.localhost"
os.environ["no_proxy"] = "127.0.0.1,localhost,sub.localhost"

import runner as R  # noqa: E402
from server import BenchmarkHandler, load_routes, run_server  # noqa: E402


def _parse_cases(spec: str) -> list[tuple[str, str]]:
    pairs = []
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if ":" not in chunk:
            raise SystemExit(f"bad --cases entry {chunk!r}; want engine:case_id")
        engine, case_id = chunk.split(":", 1)
        if engine not in ("sync", "async"):
            raise SystemExit(f"bad engine {engine!r}")
        pairs.append((engine, case_id))
    if not pairs:
        raise SystemExit("--cases is empty")
    return pairs


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tree", required=True)
    parser.add_argument("--cases", required=True)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    pairs = _parse_cases(args.cases)

    manifest = json.loads((ROOT / "benchmark" / "manifest.json").read_text(
        encoding="utf-8"))["cases"]
    by_id = {case["id"]: case for case in manifest}
    for engine, case_id in pairs:
        if case_id not in by_id:
            parser.error(f"unknown case {case_id}")
        if engine == "async" and "sync" in by_id[case_id].get("engines", []):
            parser.error(f"{case_id} is not async-scoped")

    holder = {}
    server = threading.Thread(
        target=run_server, args=(0,),
        kwargs={"ready_callback": lambda srv: holder.setdefault("srv", srv)},
        daemon=True)
    server.start()
    for _ in range(100):
        if "srv" in holder:
            break
        time.sleep(0.1)
    if "srv" not in holder:
        print("ABORT: server did not bind", file=sys.stderr)
        return 2
    port = holder["srv"].server_address[1]
    base = f"http://127.0.0.1:{port}"
    BenchmarkHandler.routes = load_routes()
    rows = []
    try:
        for engine, case_id in pairs:
            case = by_id[case_id]
            result = R.evaluate_case(base, case, 90, R.DEFAULT_MAX_PAYLOADS,
                                     R.DEFAULT_MAX_TRANSFORMS, engine=engine)
            row = asdict(result)
            expected = ("TP" if case["ground_truth"] == "vulnerable" else "TN")
            row.update({"engine": engine, "case_id": case_id,
                        "expected_verdict": expected,
                        "repro_clean": result.verdict == expected
                        and not result.error})
            rows.append(row)
            print(f"{engine:5} {case_id:20} {result.verdict:5} "
                  f"expected={expected} req={result.requests} "
                  f"err={result.error[:40]}", flush=True)
    finally:
        holder["srv"].shutdown()
        holder["srv"].server_close()

    artifact = {
        "phase": "409",
        "tree": args.tree,
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "method": ("single evaluate_case per previously failed full-gate case; "
                   "no retries; expected verdict from manifest ground_truth"),
        "controls_valid": all(row["repro_clean"] for row in rows),
        "rows": rows,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(artifact, indent=2, ensure_ascii=False),
                        encoding="utf-8")
    print(f"controls_valid={artifact['controls_valid']} wrote {args.out}")
    return 0 if artifact["controls_valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
