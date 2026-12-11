#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

PYTHON_BIN="${PYTHON:-python3}"

echo "== Python version =="
"$PYTHON_BIN" --version

echo "== compileall =="
"$PYTHON_BIN" -m compileall -q coredump_pipe_validator tests validate.py

echo "== unittest =="
"$PYTHON_BIN" -m unittest discover -s tests -p 'test_*.py' -v

echo "== strict acceptance =="
mkdir -p artifacts
"$PYTHON_BIN" -m coredump_pipe_validator acceptance \
  --profile standard \
  --seeds 16 \
  --chaos-operations 20 \
  --output artifacts/coredump-pipe-acceptance.json \
  --strict

"$PYTHON_BIN" - <<'PY'
import json
from pathlib import Path

report = json.loads(Path("artifacts/coredump-pipe-acceptance.json").read_text(encoding="utf-8"))
summary = report["gate_summary"]
assert report["overallPassed"] is True, report
assert summary["failed"] == 0, summary
print(f"acceptance gates {summary['passed']}/{summary['total']} passed")
performance = report["stages"]["performance-model"]["report"]
print("performance ratios:", performance["ratios"])
pipe_lab = report["stages"]["real_pipe_lab"]["report"]
print("real pipe lab checks:", len(pipe_lab["checks"]), "elapsed_ms:", pipe_lab["elapsed_ms"])
PY

echo "All checks passed."
