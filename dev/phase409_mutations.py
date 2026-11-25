#!/usr/bin/env python3
"""Phase 409 mutation checks for live-jar headless replay.

baseline green -> syntactically valid mutant red -> byte-identical restore.
Anchors are asserted before writing; CRLF/LF are preserved.
"""
from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERIFY = ROOT / "xssentinel" / "core" / "async_scanner_verify.py"
SCANNER = ROOT / "xssentinel" / "core" / "async_scanner.py"
GUARD = "tests/test_phase409_async_live_cookies.py"
BASE_CMD = [sys.executable, "-m", "pytest", "-q", GUARD,
            "-k", "not after_artifact"]

MUTATIONS = (
    ("drop live-jar merge", VERIFY,
     "        jar = getattr(self, \"_active_cookie_jar\", None)\n",
     "        jar = None  # mutated: live target cookies dropped\n", 1),
    ("filter for the wrong origin", VERIFY,
     "jar.filter_cookies(url).items()",
     "jar.filter_cookies('http://attacker.invalid/').items()", 1),
    ("clear jar before reading it", VERIFY,
     "        jar = getattr(self, \"_active_cookie_jar\", None)\n",
     "        self._active_cookie_jar = None\n"
     "        jar = getattr(self, \"_active_cookie_jar\", None)\n", 1),
)


def run():
    result = subprocess.run(BASE_CMD, cwd=ROOT, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return result.returncode, result.stdout


def main():
    originals = {VERIFY: VERIFY.read_bytes(), SCANNER: SCANNER.read_bytes()}
    digests = {path: hashlib.sha256(data).hexdigest()
               for path, data in originals.items()}
    newline = "\r\n" if b"\r\n" in originals[VERIFY] else "\n"
    code, output = run()
    if code != 0:
        print("ABORT: baseline not green\n" + output)
        return 2
    print("baseline: GREEN")
    for index, (label, path, old, new, expected) in enumerate(MUTATIONS):
        text = originals[path].decode("utf-8")
        old = old.replace("\n", newline)
        new = new.replace("\n", newline)
        count = text.count(old)
        if count != expected:
            print(f"ABORT: {label}: anchor count={count}")
            for item, data in originals.items():
                item.write_bytes(data)
            return 2
        path.write_bytes(text.replace(old, new, 1).encode("utf-8"))
        code, output = run()
        if code == 0:
            print(f"ABORT: {label}: mutant stayed GREEN\n{output}")
            for item, data in originals.items():
                item.write_bytes(data)
            return 2
        print(f"{label}: RED (good)")
        for item, data in originals.items():
            item.write_bytes(data)
            if hashlib.sha256(item.read_bytes()).hexdigest() != digests[item]:
                print("ABORT: restore hash mismatch")
                return 2
    code, output = run()
    if code != 0:
        print("ABORT: restored tree not green\n" + output)
        return 2
    print("restored: GREEN (sha256 identical)")
    print(f"VERDICT: PASS ({len(MUTATIONS)}/{len(MUTATIONS)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
