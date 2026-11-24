# -*- coding: utf-8 -*-
"""Phase 408 measurement wrapper: official runner, WITHOUT retry amplification.

The product and runner scoring are unchanged.  Only ``_ERROR_RETRIES`` is set
to zero before ``runner.main()`` because this host's loopback connect/refuse
path is delayed ~2s by security software; the normal two retries can turn one
unanswered case into a multi-hour hang.  Timeouts stay ERROR and are never
scored as TN.  Reports still carry ``retries=0`` and live outside the workspace.

Run like gate_run_scratch.py, for example:
  python dev/phase408_gate_no_retry.py --strict-gate --engine sync \
      --port 18931 --concurrency 4
"""
from __future__ import annotations

import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "benchmark"))
SCRATCH = pathlib.Path(os.environ.get("TEMP", "/tmp")) / "xssentinel_gate"
SCRATCH.mkdir(parents=True, exist_ok=True)

import benchmark.runner as runner  # noqa: E402

runner._RESULTS_DIR = SCRATCH
runner._ERROR_RETRIES = 0
print(f"[p408] official runner, retries disabled, scratch={SCRATCH}", flush=True)
raise SystemExit(runner.main())
