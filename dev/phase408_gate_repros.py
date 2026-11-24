#!/usr/bin/env python3
"""Phase 408: reproduce every timeout/zero-request case from the raw full gates.

No product changes and no retry amplification.  Each named case is evaluated
once through the real benchmark runner against the committed Phase 408 tree.
Expected verdict comes from the manifest ground_truth, not a hand-written list.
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

CASES = {
    "sync": ("pos-ctoss-01", "pos-blind-01", "pos-stored-03", "neg-stored-03",
             "pos-worker-01", "pos-sri-01", "neg-upload-02", "neg-sri-01"),
    "async": ("neg-upload-01", "neg-importmap-01", "pos-blind-01"),
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tree", required=True)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    manifest = json.loads((ROOT / "benchmark" / "manifest.json").read_text(
        encoding="utf-8"))["cases"]
    by_id = {case["id"]: case for case in manifest}
    for engine, ids in CASES.items():
        for case_id in ids:
            expected = ("TP" if by_id[case_id]["ground_truth"] == "vulnerable"
                        else "TN")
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
        for engine, ids in CASES.items():
            for case_id in ids:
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
        "phase": "408",
        "tree": args.tree,
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "method": ("single evaluate_case per previously unanswered full-gate "
                   "case; no retries; expected verdict from manifest ground_truth"),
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
