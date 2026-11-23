#!/usr/bin/env python3
"""Phase 408 mutation checks: exact measured pairs must have real teeth.

baseline green -> each syntactically valid mutation red -> byte-identical
restore green.  Anchors are asserted before writing; missing anchors ABORT.
Run: python dev/phase408_mutations.py
"""
from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "xssentinel" / "core" / "sandbox.py"
GUARD = "tests/test_phase408_onstart_pairs.py"
BASE_CMD = [sys.executable, "-m", "pytest", "-q", GUARD, "-k", "not documents"]

MUTATIONS = (
    ("remove measured div pair", '    ("div", "onstart"),\n', "", 1),
    ("sweep in an unmeasured host",
     '    ("input", "onstart"),\n',
     '    ("input", "onstart"),\n    ("custom-element", "onstart"),\n', 1),
    ("global handler blacklist",
     "    if (name, ev) in INERT_HANDLER_PAIRS:\n",
     '    if ev == "onstart":\n', 1),
)


def run() -> tuple[int, str]:
    completed = subprocess.run(BASE_CMD, cwd=ROOT, text=True,
                               stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT)
    return completed.returncode, completed.stdout


def main() -> int:
    original = SOURCE.read_bytes()
    digest = hashlib.sha256(original).hexdigest()
    newline = "\r\n" if b"\r\n" in original else "\n"
    code, output = run()
    if code != 0:
        print("ABORT: baseline is not green\n" + output)
        return 2
    print("baseline: GREEN")
    passed = 0
    for label, old, new, expected in MUTATIONS:
        text = original.decode("utf-8")
        old = old.replace("\n", newline)
        new = new.replace("\n", newline)
        count = text.count(old)
        if count != expected:
            print(f"ABORT: {label}: anchor count={count}, expected={expected}")
            SOURCE.write_bytes(original)
            return 2
        SOURCE.write_bytes(text.replace(old, new, 1).encode("utf-8"))
        code, output = run()
        if code == 0:
            print(f"ABORT: {label}: mutant stayed GREEN\n{output}")
            SOURCE.write_bytes(original)
            return 2
        print(f"{label}: RED (good)")
        passed += 1
        SOURCE.write_bytes(original)
        restored = hashlib.sha256(SOURCE.read_bytes()).hexdigest()
        if restored != digest:
            print("ABORT: byte restore hash mismatch")
            return 2
    code, output = run()
    if code != 0:
        print("ABORT: restored tree is not green\n" + output)
        return 2
    print("restored: GREEN (sha256 identical)")
    print(f"VERDICT: PASS ({passed}/{len(MUTATIONS)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
