from __future__ import annotations

import threading
import tempfile
import unittest
from pathlib import Path

from coredump_pipe_validator.collector import DumpCoordinator
from coredump_pipe_validator.errors import (
    CommitConflictError,
    CoreDumpError,
    IdentityMismatchError,
    LeaseFencedError,
)
from coredump_pipe_validator.models import BlockFrame, DumpStatus, ProcessIdentity
from coredump_pipe_validator.scenarios import (
    run_resource_boundary_drill,
    send_compressed_core,
    send_raw_core,
)
from coredump_pipe_validator.verifier import audit_complete_dump, audit_quarantine_file

BOOT = "boot-unit-test"


def identity(pid: int, start: int, crash: str) -> ProcessIdentity:
    return ProcessIdentity(pid=pid, start_time_ns=start, boot_id=BOOT, crash_id=crash)


class CommitAndIsolationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory(prefix="cdp-test-")
        self.root = Path(self.tempdir.name)
        self.coordinator = DumpCoordinator(self.root / "collector")

    def tearDown(self) -> None:
        self.coordinator.close()
        self.tempdir.cleanup()

    def test_raw_complete_dump_passes_post_commit_audit(self) -> None:
        ident = identity(4242, 1_000_000_000, "raw-ok")
        session = send_raw_core(self.coordinator, ident, variant=1)
        result = self.coordinator.commit_session(session.session_id)
        self.assertTrue(result.ok, result.reasons)
        audit = audit_complete_dump(result.dump_path, result.manifest_path)
        self.assertTrue(audit["all_passed"], audit["checks"])
        self.assertEqual(audit["process_instance_id"], ident.process_instance_id)
        self.assertEqual(audit["collector_generation"], 1)

    def test_compressed_complete_dump_passes_audit(self) -> None:
        ident = identity(4243, 2_000_000_000, "compressed-ok")
        session, _blob, segments = send_compressed_core(
            self.coordinator, ident, segment_size=128, variant=2
        )
        result = self.coordinator.commit_session(session.session_id)
        self.assertTrue(result.ok, result.reasons)
        audit = audit_complete_dump(result.dump_path, result.manifest_path)
        self.assertTrue(audit["all_passed"], audit)
        self.assertEqual(len(result.manifest["segments"]), len(segments))

    def test_missing_end_and_segments_are_quarantined_not_committed(self) -> None:
        partial_identity = identity(4244, 3_000_000_000, "partial")
        session = self.coordinator.open_session(partial_identity)
        self.coordinator.begin_session_frame(session)
        from coredump_pipe_validator.scenarios import send_section_frame

        send_section_frame(self.coordinator, session, partial_identity, "header", 1)
        result = self.coordinator.commit_session(session.session_id)
        self.assertFalse(result.ok)
        failure = audit_quarantine_file(result.failure_path)
        self.assertFalse(failure["complete"])
        self.assertEqual(failure["reason"], "incomplete")
        self.assertEqual(list((self.coordinator.store.complete_dir).glob(f"{session.dump_id}*")), [])

        compressed_identity = identity(4245, 4_000_000_000, "compressed-partial")
        compressed_session, _blob, segments = send_compressed_core(
            self.coordinator,
            compressed_identity,
            segment_size=128,
            segments_to_send=2,
            finish=False,
        )
        compressed_result = self.coordinator.commit_session(compressed_session.session_id)
        self.assertFalse(compressed_result.ok)
        compressed_failure = audit_quarantine_file(compressed_result.failure_path)
        self.assertFalse(compressed_failure["complete"])

    def test_truncated_compressed_segment_is_corrupt(self) -> None:
        ident = identity(4246, 5_000_000_000, "truncated-segment")
        session, _blob, _segments = send_compressed_core(
            self.coordinator, ident, segment_size=1024, truncate_last_bytes=4
        )
        result = self.coordinator.commit_session(session.session_id)
        self.assertFalse(result.ok)
        failure = audit_quarantine_file(result.failure_path)
        self.assertEqual(failure["reason"], "corrupt")
        self.assertFalse(failure["complete"])

    def test_identity_mismatch_is_rejected_and_isolated(self) -> None:
        first = identity(4247, 6_000_000_000, "instance-a")
        second = identity(4247, 7_000_000_000, "instance-b")
        session = self.coordinator.open_session(first)
        frame = BlockFrame(
            sequence=1,
            kind="section",
            section="stack",
            payload=b"wrong instance",
            identity=second,
        )
        with self.assertRaises(IdentityMismatchError):
            self.coordinator.accept_frame(session, frame)
        sample = self.coordinator.quarantine_session(
            session,
            reason=DumpStatus.IDENTITY_MISMATCH,
            detail="test cross-instance block",
        )
        failure = audit_quarantine_file(session.failure_path)
        self.assertEqual(sample.reason, "identity_mismatch")
        self.assertEqual(failure["reason"], "identity_mismatch")

    def test_concurrent_consumers_have_one_commit_winner(self) -> None:
        ident = identity(6001, 8_000_000_000, "concurrent-commit")
        session = send_raw_core(self.coordinator, ident)
        before = self.coordinator.metrics.counters.get("dumps_committed", 0)
        barrier = threading.Barrier(4)
        results: list[object] = []
        errors: list[BaseException] = []

        def worker() -> None:
            barrier.wait()
            try:
                results.append(self.coordinator.commit_session(session.session_id))
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 4)
        self.assertTrue(all(getattr(result, "ok") for result in results))
        self.assertEqual(session.commit_attempts, 1)
        self.assertEqual(
            self.coordinator.metrics.counters.get("dumps_committed", 0) - before,
            1,
        )
        audit = audit_complete_dump(session.final_path, session.manifest_path)
        self.assertTrue(audit["all_passed"])

    def test_commit_token_mismatch_rejected(self) -> None:
        ident = identity(6002, 9_000_000_000, "token")
        session = send_raw_core(self.coordinator, ident)
        with self.assertRaises(CommitConflictError):
            self.coordinator.commit_session(session.session_id, commit_token="bad-token")
        result = self.coordinator.commit_session(session.session_id)
        self.assertTrue(result.ok)


class RestartAndFencingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory(prefix="cdp-restart-test-")
        self.root = Path(self.tempdir.name)
        self.coordinator = DumpCoordinator(self.root / "collector")

    def tearDown(self) -> None:
        self.coordinator.close()
        self.tempdir.cleanup()

    def test_restart_quarantines_old_generation_and_separates_pid_reuse(self) -> None:
        old_identity = identity(4242, 1_000_000_000, "old-instance")
        old_session = self.coordinator.open_session(old_identity)
        self.coordinator.begin_session_frame(old_session)
        from coredump_pipe_validator.scenarios import send_section_frame

        send_section_frame(self.coordinator, old_session, old_identity, "stack", 1)
        restart = self.coordinator.restart(reason="test-restart")
        self.assertTrue(restart.within_deadline)
        self.assertLess(restart.recovery_ms, 4000)
        self.assertEqual(restart.generation_after, 2)
        self.assertEqual(old_session.status.value, "quarantined")
        self.assertTrue(Path(old_session.failure_path).exists())
        with self.assertRaises(LeaseFencedError):
            old_session.writer.write_all(b"stale")
        stale_frame = BlockFrame(
            sequence=9, kind="section", section="stack", payload=b"stale", identity=old_identity
        )
        with self.assertRaises(LeaseFencedError):
            self.coordinator.accept_frame(old_session, stale_frame)
        self.assertFalse(old_session.data_path.exists())

        reused_identity = identity(4242, 2_000_000_000, "new-instance")
        new_session = send_raw_core(self.coordinator, reused_identity, variant=4)
        result = self.coordinator.commit_session(new_session.session_id)
        self.assertTrue(result.ok, result.reasons)
        audit = audit_complete_dump(result.dump_path, result.manifest_path)
        self.assertEqual(audit["process_instance_id"], reused_identity.process_instance_id)
        self.assertEqual(audit["collector_generation"], 2)
        dump_bytes = Path(result.dump_path).read_bytes()
        self.assertIn(reused_identity.process_instance_id.encode(), dump_bytes)
        self.assertNotIn(old_identity.process_instance_id.encode(), dump_bytes)

    def test_second_process_lock_is_rejected(self) -> None:
        second = None
        try:
            with self.assertRaises(CoreDumpError):
                second = DumpCoordinator(self.root / "collector")
        finally:
            if second is not None:
                second.close()


class ResourceBoundaryTests(unittest.TestCase):
    def test_boundary_drill_enforces_all_caps(self) -> None:
        report = run_resource_boundary_drill()
        self.assertTrue(report["all_passed"])
        self.assertEqual(len(report["checks"]), 6)
        snapshot = report["resource_snapshot"]
        self.assertGreater(snapshot["pipe_references"]["rejections"], 0)
        self.assertGreater(snapshot["wait_queue"]["rejections"] if "rejections" in snapshot["wait_queue"] else 0, 0)
        self.assertEqual(snapshot["failed_samples"]["items"], 3)


if __name__ == "__main__":
    unittest.main()
