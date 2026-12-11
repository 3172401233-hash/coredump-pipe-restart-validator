from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from coredump_pipe_validator.cli import main
from coredump_pipe_validator.errors import PipeBackpressureTimeout
from coredump_pipe_validator.models import BlockFrame, ProcessIdentity
from coredump_pipe_validator.pipe_lab import run_real_pipe_lab
from coredump_pipe_validator.pipe_transport import write_frame_to_pipe


class RealPipeLabTests(unittest.TestCase):
    def test_full_pipe_lab_passes(self) -> None:
        report = run_real_pipe_lab(concurrent_pipes=3)
        self.assertTrue(report["all_passed"])
        self.assertGreaterEqual(len(report["checks"]), 15)
        names = {check["name"] for check in report["checks"]}
        self.assertIn("crash-helper-observes-pipe-backpressure-timeout", names)
        self.assertIn("unaffected-pipe-completes-during-backpressure", names)
        self.assertTrue(all(check["ok"] for check in report["checks"]))
        self.assertLess(report["elapsed_ms"], 10_000)

    def test_full_pipe_write_times_out_when_buffer_full(self) -> None:
        read_fd, write_fd = os.pipe()
        try:
            identity = ProcessIdentity(9999, 1, "boot", crash_id="timeout-pipe")
            frame = BlockFrame(
                sequence=1,
                kind="section",
                section="memory",
                payload=b"x" * 128 * 1024,
                identity=identity,
                metadata={"encoding": "binary"},
            )
            with self.assertRaises(PipeBackpressureTimeout):
                write_frame_to_pipe(write_fd, frame, timeout_ms=80)
        finally:
            os.close(read_fd)
            os.close(write_fd)


class CliAcceptanceTests(unittest.TestCase):
    def test_quick_acceptance_cli_writes_report(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cdp-cli-test-") as tempdir:
            output = Path(tempdir) / "acceptance.json"
            exit_code = main(
                [
                    "acceptance",
                    "--profile",
                    "quick",
                    "--strict",
                    "--output",
                    str(output),
                ]
            )
            self.assertEqual(exit_code, 0)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertTrue(report["overallPassed"])
            self.assertEqual(report["gate_summary"]["failed"], 0)
            self.assertGreaterEqual(report["gate_summary"]["total"], 50)

    def test_performance_cli(self) -> None:
        self.assertEqual(main(["performance"]), 0)


if __name__ == "__main__":
    unittest.main()
