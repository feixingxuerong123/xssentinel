"""Run the whole test suite file-by-file with one automatic retry.

Why this exists: on this host a security product intermittently kills
loopback connections, so a SINGLE-process `pytest tests/` wedges.  Running
file-by-file with a per-file timeout and one retry is the only reliable
full-suite gate here (file count is whatever tests/ holds at run time --
a count frozen in this docstring rotted from 46 to 129 within a few
months, so it is not written down anymore; expect 10+ minutes).  Usage:

    python tests/run_all_batched.py            # all files
    python tests/run_all_batched.py --quiet    # only print failures
    python tests/run_all_batched.py --jobs 4   # parallel file subprocesses (opt-in)

Exit code: number of files that still fail after the retry (0 = green).

--jobs N runs N file-subprocesses concurrently.  The default is 1, which
keeps the historical sequential behavior: same per-file timeout and retry
semantics, same verdicts, same logs, same reports, same exit code.  The
flag exists because the wall clock is top-heavy (measured 2026-11-01:
top-15 files = 1462s of 2386s, ~61%, while the median file is seconds);
it is opt-in because this host's loopback degrades under load -- start
low (2-4) and as always quote the green count AND the skip count together.
"""
from __future__ import annotations
import os
import re
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PER_FILE_TIMEOUT = 540        # seconds
# Phase 114: per-file overrides.  test_benchmark_fp.py runs one FULL CLI
# scan per safe manifest case (47+ of them since Phases 109-113 added the
# blind-spot families), which on a slow host exceeds the default budget
# even though nothing is wrong.  The file is the FPR regression gate, so
# it gets its own, larger budget instead of being trimmed down.
PER_FILE_TIMEOUT_OVERRIDES = {
    # Phase 203: the parity gate runs a 12-endpoint reflection slice AND a
    # 12-endpoint DOM slice (real browser renders) through BOTH engines --
    # legitimately the slowest gate file in the suite.
    "test_engine_parity_gate.py": 1500,
    "test_benchmark_fp.py": 1800,
    # Measured 2026-09-26: 11 passed in 3112s on this host -- the budget
    # accounting tests are legitimately slow on the degraded loopback,
    # not wedged.  The old 540s ceiling burned 2 retries and recorded the
    # file "unverified" every gate; a green gate needs its real budget.
    "test_async_budget.py": 3600,
}
RETRIES = 1

# Per-file progress lines from parallel workers must not interleave
# mid-line; print() is a single call under this lock in _run_one.
_PRINT_LOCK = threading.Lock()


LOG_DIR = os.path.join(ROOT, "benchmark", "results", "regression_logs")
RUN_TS = time.strftime("%Y%m%d-%H%M%S")


# ---------------------------------------------------------------------------
# Phase 393: hand every child interpreter a TEMP it can actually write
# ---------------------------------------------------------------------------
# Same host defect tests/conftest.py documents (Phase 346): a process started
# from this workspace tree cannot write %TEMP%.  Until now each child pytest
# process discovered that for itself -- and CPython's discovery path
# (``tempfile._get_default_tempdir``) proves a candidate usable by writing a
# random 8-character file containing the 4-byte marker ``b"blat"``.  Its
# last-resort candidate is the CWD, which IS writable here, so every child
# left one such file in the repository root.  Measured 2026-12-06: ~150
# stale files after one regression run, every one of them in ``git status``.
#
# On this host the delete of that probe does not take effect either (the call
# returns success, the file stays), so nothing cleans up after itself.
#
# Setting TEMP here -- before any child starts -- means the child never runs
# that discovery path at all: it inherits a usable directory.
def _usable_temp_dir() -> str:
    """First directory a child interpreter can really write, or ``""``."""
    candidates = []
    env_root = os.environ.get("TEMP") or os.environ.get("TMP")
    if env_root:
        candidates.append(env_root)
    candidates.append(os.path.join(HERE, "_pytest_tmp"))
    for cand in candidates:
        try:
            os.makedirs(cand, exist_ok=True)
            probe = os.path.join(cand, ".xssentinel-batch-probe")
            with open(probe, "w", encoding="utf-8") as fh:
                fh.write("x")
            try:
                os.remove(probe)
            except OSError:
                pass      # delete does not take effect on this host
            return cand
        except OSError:
            continue
    return ""


CHILD_TEMP = _usable_temp_dir()
if CHILD_TEMP:
    os.environ["TEMP"] = CHILD_TEMP
    os.environ["TMP"] = CHILD_TEMP
    os.environ["TMPDIR"] = CHILD_TEMP


def _dump_log(path: str, attempts: list) -> None:
    """Persist captured pytest output.

    With --quiet the runner used to throw every file's output away and
    print only "FAIL <file>" -- a red gate with no way to see WHY short of
    re-running the whole file (which, on a degraded-loopback host, can
    take hours).  Evidence must survive the run.
    """
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        buf = []
        for attempt, rc, out, err in attempts:
            buf.append(f"===== attempt {attempt} rc={rc} =====")
            for label, blob in (("stdout", out), ("stderr", err)):
                if not blob:
                    continue
                text = blob.decode("utf-8", "replace") \
                    if isinstance(blob, bytes) else str(blob)
                buf.append(f"--- {label} ---")
                buf.append(text[-20000:])
        buf.append("")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(buf))
    except Exception as e:          # logging must never break the gate
        print(f"[!] could not write {path}: {e}", flush=True)


def _skip_counts(stdout) -> tuple:
    """(skipped_tests, all_skipped) from a pytest summary line.

    A green file is not the same claim as a file that RAN.  Several files
    carry `pytestmark = skipif(not SOCKETPAIR_OK, ...)` -- 21 of them, by
    the AST count in dev/_socketpair_gate_flip_probe.py -- and when this
    host throttles socketpair they report "skipped" and the runner still
    counts them green.  Without this, "170/170 files green" reads as
    "everything ran" when it only means "nothing failed".

    Returns the count of SKIPPED tests, and whether the file was skipped
    WHOLE (every test skipped, i.e. the file contributed nothing).
    """
    # 20 files by the AST census in dev/_audit_test_suite.py (2026-10-07);
    # the "21" in earlier notes came from a probe whose classifier also
    # counted per-test markers.  Quote the census, not the probe.


    text = (stdout or b"")
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    m = re.search(r"(\d+) skipped", text)
    skipped = int(m.group(1)) if m else 0
    p = re.search(r"(\d+) passed", text)
    passed = int(p.group(1)) if p else 0
    return skipped, (skipped > 0 and passed == 0)


# pytest exit code 5 = "no tests were collected".  A module-level skip
# (pytest.importorskip / pytest.skip(allow_module_level=True)) reports
# exactly that -- measured on pytest 9.1.1 and 9.2.0, where a file whose
# module skips itself prints "1 skipped" and exits 5, never 0.  Per-test
# skip markers exit 0 instead, so a whole-file skip reached the gate as a
# red file (the hosted CI run of 2026-10-29 failed on exactly this, with
# PyYAML absent).  An EMPTY file also exits 5 but prints no skip count --
# that one must stay red, because it contributes nothing for a reason
# nobody declared.
NO_TESTS_COLLECTED = 5


def _module_skipped(rc, stdout) -> bool:
    """True only for a declared module-level skip, never for an empty file."""
    if rc != NO_TESTS_COLLECTED:
        return False
    skipped, _whole = _skip_counts(stdout)
    return skipped > 0


def _file_verdict(rc, stdout) -> str:
    """'green' | 'whole-skip' | 'red' -- the single decision point.

    'whole-skip' counts as green in the gate but is reported loudly in the
    skip section: the file contributed nothing, and a green gate with
    skipped files is not the same claim as one where everything ran.
    """
    if rc == 0:
        return "green"
    if _module_skipped(rc, stdout):
        return "whole-skip"
    return "red"


def _write_timing_report(timings: list, failures: list, dt: float) -> str:
    """Persist per-file wall time.

    The gate has always printed only its total.  With 170 files and a
    6700s run, "which file is slow" was unanswerable without re-running
    everything -- so speed work on the suite was guesswork.  The total is
    still the headline; this is the evidence behind it.
    """
    path = os.path.join(LOG_DIR, RUN_TS, "_timings.txt")
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        lines = [f"total {dt:.0f}s  files {len(timings)}  "
                 f"failures {len(failures)}",
                 "# file seconds  (sorted slowest first)"]
        for f, secs in sorted(timings, key=lambda t: -t[1]):
            lines.append(f"{secs:8.1f}  {f}")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    except Exception as e:      # reporting must never break the gate
        print(f"[!] could not write timing report: {e}", flush=True)
        return ""
    return path


def _parse_jobs(argv) -> int:
    """--jobs N (separate-arg form), default 1.

    Malformed input must fail loudly.  A typo that silently fell back to
    serial would look like parallelism and deliver a 4x-slower gate --
    the same 'looks green, means nothing' trap one level up.
    """
    if "--jobs" not in argv:
        return 1
    i = argv.index("--jobs")
    if i + 1 >= len(argv):
        raise SystemExit("--jobs requires a positive integer (got nothing)")
    raw = argv[i + 1]
    try:
        n = int(raw)
    except ValueError:
        raise SystemExit(f"--jobs requires an integer (got {raw!r})")
    if n < 1:
        raise SystemExit(f"--jobs must be >= 1 (got {n})")
    return n


def _run_one(f: str, quiet: bool) -> tuple:
    """Run one test file to a verdict: the unit the pool maps over.

    The historical per-file loop body, verbatim in behavior: same budget
    lookup, same retry-unless-not-red loop, same verdict, same log
    dumping, same printing.  Returns (file, verdict, skipped, whole_file,
    seconds); the caller aggregates in file order, so the summary is
    identical to the sequential run's regardless of completion order.
    """
    budget = PER_FILE_TIMEOUT_OVERRIDES.get(f, PER_FILE_TIMEOUT)
    t_file = time.perf_counter()
    rc = 1
    attempts: list = []
    for attempt in range(RETRIES + 1):
        try:
            r = subprocess.run(
                [sys.executable, "-m", "pytest", os.path.join(HERE, f),
                 "-q"],
                cwd=ROOT, timeout=budget,
                capture_output=True)
            rc = r.returncode
            attempts.append((attempt, rc, r.stdout, r.stderr))
        except subprocess.TimeoutExpired as exc:
            rc = 2   # hung file: treat as failure, do not kill the gate
            attempts.append((attempt, "TIMEOUT",
                             exc.stdout or b"", exc.stderr or b""))
        verdict = _file_verdict(rc, attempts[-1][2])
        if verdict != "red":
            break
    last_stdout = attempts[-1][2] if attempts else b""
    verdict = _file_verdict(rc, last_stdout)
    skipped, whole = 0, False
    if verdict in ("green", "whole-skip"):
        skipped, whole = _skip_counts(last_stdout)
    secs = time.perf_counter() - t_file
    log_path = os.path.join(LOG_DIR, RUN_TS, f + ".log")
    if attempts and (verdict == "red" or len(attempts) > 1):
        _dump_log(log_path, attempts)
    with _PRINT_LOCK:
        if verdict == "red":
            log_note = f"  log: {log_path}" if os.path.exists(log_path) else ""
            print(f"FAIL {f}{log_note}", flush=True)
            if not quiet:
                # last_stdout, not the loop's `r`: the timeout path never
                # binds `r` (Phase 322 hit the same shape in scanner.py).
                tail = last_stdout[-2000:].decode("utf-8", "replace")
                print(tail, flush=True)
        else:
            if not quiet:
                label = "skip" if verdict == "whole-skip" else "ok  "
                print(f"{label} {f}", flush=True)
    return (f, verdict, skipped, whole, secs)


def main() -> int:
    quiet = "--quiet" in sys.argv
    jobs = _parse_jobs(sys.argv)
    # Any argv item that names a test file limits the run to those files --
    # lets a long degraded run be resumed file by file instead of redone.
    wanted = [a for a in sys.argv[1:] if a.startswith("test_")]
    os.environ.setdefault("NO_PROXY", "127.0.0.1,localhost")
    files = sorted(f for f in os.listdir(HERE)
                   if f.startswith("test_") and f.endswith(".py"))
    if wanted:
        files = [f for f in files if f in wanted]
    failures: list[str] = []
    skipped_files: list[tuple] = []   # (file, skipped_test_count)
    timings: list[tuple] = []         # (file, seconds) -- every file, incl. fails
    t0 = time.perf_counter()
    if jobs == 1:
        records = [_run_one(f, quiet) for f in files]
    else:
        # map() preserves input order, so the aggregate below is identical
        # to the sequential run's regardless of completion order.  Threads
        # (not processes) suffice: the unit of work is a blocking
        # subprocess.run, which releases the GIL while the child runs.
        if not quiet:
            print(f"[runner] jobs={jobs}: file subprocesses run concurrently; "
                  f"per-file timeout/retry semantics unchanged", flush=True)
        with ThreadPoolExecutor(max_workers=jobs) as ex:
            records = list(ex.map(lambda f: _run_one(f, quiet), files))
    dt = time.perf_counter() - t0
    failures = [f for f, v, _s, _w, _sec in records if v == "red"]
    timings = [(f, sec) for f, _v, _s, _w, sec in records]
    skipped_files = [(f, s, w) for f, v, s, w, _sec in records
                     if v in ("green", "whole-skip") and s]
    print(f"\n{len(files) - len(failures)}/{len(files)} files green "
          f"in {dt:.0f}s; failures: {failures or 'none'}")
    # 'green' means 'nothing failed', not 'everything ran'.  Report the
    # second number so the first one cannot be read as the second.
    total_skipped = sum(n for _f, n, _w in skipped_files)
    whole = [f for f, n, w in skipped_files if w]
    if skipped_files:
        print(f"skipped tests: {total_skipped} across "
              f"{len(skipped_files)} file(s)")
        for f, n, w in skipped_files:
            print(f"  SKIP {f}: {n} skipped"
                  f"{'  (WHOLE FILE -- contributed nothing)' if w else ''}")
    else:
        print("skipped tests: 0")
    if whole:
        print(f"\n! {len(whole)} file(s) contributed nothing to this gate "
              f"while counting as green.\n  A green gate with skipped "
              f"files is not the same claim as a green gate\n  where "
              f"everything ran; quote both numbers together.")
    # Slowest files: without a per-file number, "the gate is slow" cannot
    # be turned into "this file is slow", and speed work stays guesswork.
    if timings:
        slowest = sorted(timings, key=lambda t: -t[1])[:15]
        top = sum(s for _f, s in slowest)
        print(f"\nslowest {len(slowest)} files "
              f"(sum {top:.0f}s; wall {dt:.0f}s):")
        for f, secs in slowest:
            print(f"  {secs:8.1f}s  {f}")
        tp = _write_timing_report(timings, failures, dt)
        if tp:
            print(f"per-file timings: {tp}")
    if failures:
        print(f"logs: {os.path.join(LOG_DIR, RUN_TS)}")
    return len(failures)


if __name__ == "__main__":
    sys.exit(main())
