"""Real pipe/thread/filesystem lab for the coredump restart failure chain."""

from __future__ import annotations

import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from .collector import DumpCoordinator
from .errors import PipeBackpressureTimeout
from .models import BlockFrame, DumpStatus, FailureSample, canonical_json
from .pipe_transport import PipeCollectorService, write_frame_to_pipe
from .protocol import CoreSection, build_core_blob, compress_segments
from .scenarios import BOOT_ID, REQUIRED_SECTIONS, identity, section_payload
from .verifier import audit_complete_dump, audit_quarantine_file


def build_raw_frames(identity_value: Any, variant: int = 0) -> list[BlockFrame]:
    frames = [
        BlockFrame(
            sequence=0,
            kind="session_begin",
            identity=identity_value,
            metadata={"transport": "real-pipe"},
        )
    ]
    for index, kind in enumerate(REQUIRED_SECTIONS, start=1):
        frames.append(
            BlockFrame(
                sequence=index,
                kind="section",
                section=kind,
                payload=canonical_json(section_payload(identity_value, kind, variant)),
                identity=identity_value,
            )
        )
    frames.append(
        BlockFrame(
            sequence=1_000_000_000,
            kind="session_end",
            identity=identity_value,
        )
    )
    return frames


def send_frames(write_fd: int, frames: list[BlockFrame], *, timeout_ms: float = 2000) -> None:
    for frame in frames:
        write_frame_to_pipe(write_fd, frame, timeout_ms=timeout_ms)


def _check(checks: list[dict[str, Any]], name: str, condition: bool, **detail: Any) -> None:
    checks.append({"name": name, "ok": bool(condition), **detail})
    if not condition:
        raise AssertionError(f"pipe lab check failed: {name}: {detail}")


def run_real_pipe_lab(
    root: str | Path | None = None,
    *,
    concurrent_pipes: int = 4,
) -> dict[str, Any]:
    root = Path(root or tempfile.mkdtemp(prefix="coredump-pipe-lab-"))
    coordinator = DumpCoordinator(root / "collector")
    service = PipeCollectorService(coordinator)
    checks: list[dict[str, Any]] = []
    started_at = time.perf_counter()

    try:
        # 1. One complete dump travels through a real OS pipe.
        read_fd, write_fd = os.pipe()
        clean_identity = identity(7701, 7_701_000_000, "pipe-clean")
        handle = service.attach("pipe-clean", read_fd, write_fd, clean_identity)
        send_frames(write_fd, build_raw_frames(clean_identity, variant=1))
        service.close_write(write_fd)
        handle = service.join("pipe-clean", timeout=5)
        clean_result = handle.result or service.results.get(handle.session_id)
        _check(
            checks,
            "clean-real-pipe-reader-exited",
            not handle.thread.is_alive(),
            errors=service.errors.get("pipe-clean"),
        )
        _check(
            checks,
            "clean-real-pipe-committed",
            clean_result is not None and clean_result.ok,
            result=clean_result.__dict__ if clean_result else None,
            errors=service.errors,
        )
        clean_audit = audit_complete_dump(clean_result.dump_path, clean_result.manifest_path)
        _check(checks, "clean-real-pipe-audit", clean_audit["all_passed"], audit=clean_audit)

        # 2. Collector restart advances generation; a reused PID gets a new instance.
        restart_report = coordinator.restart(reason="real-pipe-lab-restart")
        _check(
            checks,
            "pipe-lab-restart-within-4s",
            restart_report.within_deadline,
            recovery_ms=restart_report.recovery_ms,
        )
        read_fd2, write_fd2 = os.pipe()
        reuse_identity = identity(7701, 8_802_000_000, "pipe-reuse")
        handle2 = service.attach("pipe-reuse", read_fd2, write_fd2, reuse_identity)
        send_frames(write_fd2, build_raw_frames(reuse_identity, variant=2))
        service.close_write(write_fd2)
        handle2 = service.join("pipe-reuse", timeout=5)
        reuse_result = handle2.result or service.results.get(handle2.session_id)
        _check(checks, "reuse-pipe-committed", reuse_result is not None and reuse_result.ok,
               result=reuse_result.__dict__ if reuse_result else None, errors=service.errors)
        reuse_audit = audit_complete_dump(reuse_result.dump_path, reuse_result.manifest_path)
        reuse_bytes = Path(reuse_result.dump_path).read_bytes()
        _check(
            checks,
            "reused-pid-separated-in-pipe-lab",
            reuse_audit["all_passed"]
            and reuse_audit["process_instance_id"] == reuse_identity.process_instance_id
            and reuse_audit["collector_generation"] == 2
            and reuse_identity.process_instance_id.encode() in reuse_bytes
            and clean_identity.process_instance_id.encode() not in reuse_bytes,
            clean_instance=clean_identity.process_instance_id,
            reuse_instance=reuse_identity.process_instance_id,
            audit=reuse_audit,
        )

        # 3. A pipe carrying only two of four compressed segments ends early.
        read_fd3, write_fd3 = os.pipe()
        partial_identity = identity(7703, 7_703_000_000, "pipe-partial")
        handle3 = service.attach("pipe-partial", read_fd3, write_fd3, partial_identity)
        blob = build_core_blob(
            [CoreSection(kind, section_payload(partial_identity, kind, 3)) for kind in REQUIRED_SECTIONS]
        )
        segments = compress_segments(blob, segment_size=128)
        partial_frames = [
            BlockFrame(sequence=0, kind="session_begin", identity=partial_identity),
        ]
        for index, segment in enumerate(segments[:2]):
            partial_frames.append(
                BlockFrame(
                    sequence=100 + index,
                    kind="compressed_segment",
                    payload=segment["compressed"],
                    identity=partial_identity,
                    metadata={
                        "index": index,
                        "uncompressed_len": segment["uncompressed_len"],
                        "crc32": segment["crc32"],
                        "sha256": segment["sha256"],
                        "segment_count": len(segments),
                        "final": False,
                        "blob_sha256": segment["sha256"] and __import__("hashlib").sha256(blob).hexdigest(),
                    },
                )
            )
        send_frames(write_fd3, partial_frames, timeout_ms=1000)
        service.close_write(write_fd3)
        handle3 = service.join("pipe-partial", timeout=5)
        partial_result = handle3.result or service.results.get(handle3.session_id)
        _check(checks, "partial-pipe-dump-is-not-complete",
               partial_result is not None and not partial_result.ok
               and Path(partial_result.failure_path).exists(),
               result=partial_result.__dict__ if partial_result else None,
               errors=service.errors.get("pipe-partial"))
        partial_failure = audit_quarantine_file(partial_result.failure_path)
        _check(checks, "partial-pipe-failure-marked", partial_failure["complete"] is False,
               failure=partial_failure)

        # 4. Several independent crash pipes are processed concurrently.
        concurrent_handles: list[tuple[Any, threading.Thread, ProcessIdentity]] = []
        writer_threads: list[threading.Thread] = []
        for index in range(concurrent_pipes):
            r_fd, w_fd = os.pipe()
            concurrent_identity = identity(7800 + index, 7_800_000_000 + index * 1000, f"pipe-conc-{index}")
            concurrent_handle = service.attach(
                f"pipe-conc-{index}", r_fd, w_fd, concurrent_identity
            )

            def writer(write_end: int, frames: list[BlockFrame]) -> None:
                try:
                    send_frames(write_end, frames, timeout_ms=3000)
                finally:
                    service.close_write(write_end)

            writer_thread = threading.Thread(
                target=writer,
                args=(w_fd, build_raw_frames(concurrent_identity, index + 10)),
                name=f"cdp-pipe-writer-{index}",
                daemon=True,
            )
            writer_thread.start()
            writer_threads.append(writer_thread)
            concurrent_handles.append((concurrent_handle, writer_thread, concurrent_identity))
        for writer_thread in writer_threads:
            writer_thread.join(timeout=5)
        concurrent_audits = []
        for index, (concurrent_handle, _writer, concurrent_identity) in enumerate(concurrent_handles):
            concurrent_handle = service.join(f"pipe-conc-{index}", timeout=5)
            result = concurrent_handle.result or service.results.get(concurrent_handle.session_id)
            audit = audit_complete_dump(result.dump_path, result.manifest_path)
            concurrent_audits.append(audit)
            _check(
                checks,
                f"concurrent-pipe-{index}-committed",
                result is not None and result.ok and audit["all_passed"],
                audit=audit,
                errors=service.errors.get(f"pipe-conc-{index}"),
            )

        # 5. A stalled disk writer causes pipe backpressure for one crash only.
        bp_identity = identity(7901, 7_901_000_000, "pipe-backpressure")
        bp_session = coordinator.open_session(bp_identity)
        stall_event = coordinator.store.faults.stall_session(
            bp_session.session_id, timeout_s=10.0
        )
        bp_r, bp_w = os.pipe()
        bp_handle = service.attach(
            "pipe-backpressure", bp_r, bp_w, bp_identity, session=bp_session
        )
        backpressure_seen = False
        writer_error: str | None = None

        def backpressure_writer() -> None:
            nonlocal backpressure_seen, writer_error
            try:
                header_frame = BlockFrame(
                    sequence=1,
                    kind="section",
                    section="header",
                    payload=canonical_json(section_payload(bp_identity, "header", 20)),
                    identity=bp_identity,
                )
                write_frame_to_pipe(bp_w, header_frame, timeout_ms=1000)
                for sequence in range(16):
                    payload = bytes([65 + (sequence % 26)]) * 65_536
                    memory_frame = BlockFrame(
                        sequence=100 + sequence,
                        kind="section",
                        section="memory",
                        payload=payload,
                        identity=bp_identity,
                        metadata={"encoding": "binary"},
                    )
                    write_frame_to_pipe(bp_w, memory_frame, timeout_ms=120)
            except PipeBackpressureTimeout as exc:
                backpressure_seen = True
                writer_error = str(exc)
            except Exception as exc:  # noqa: BLE001 - record and close
                writer_error = f"{type(exc).__name__}: {exc}"
            finally:
                service.close_write(bp_w)

        bp_writer_thread = threading.Thread(target=backpressure_writer, daemon=True)
        bp_writer_thread.start()
        bp_writer_thread.join(timeout=4)
        _check(
            checks,
            "crash-helper-observes-pipe-backpressure-timeout",
            backpressure_seen and not bp_writer_thread.is_alive(),
            writer_error=writer_error,
        )

        # An unrelated pipe must still complete while the stalled session exists.
        unaffected_identity = identity(7902, 7_902_000_000, "pipe-unaffected")
        ok_r, ok_w = os.pipe()
        ok_handle = service.attach("pipe-unaffected", ok_r, ok_w, unaffected_identity)
        send_frames(ok_w, build_raw_frames(unaffected_identity, 21), timeout_ms=3000)
        service.close_write(ok_w)
        ok_handle = service.join("pipe-unaffected", timeout=5)
        unaffected_result = ok_handle.result or service.results.get(ok_handle.session_id)
        unaffected_audit = audit_complete_dump(unaffected_result.dump_path, unaffected_result.manifest_path)
        _check(
            checks,
            "unaffected-pipe-completes-during-backpressure",
            unaffected_result is not None and unaffected_result.ok and unaffected_audit["all_passed"],
            audit=unaffected_audit,
            errors=service.errors.get("pipe-unaffected"),
        )

        stall_event.set()
        bp_handle = service.join("pipe-backpressure", timeout=8)
        coordinator.add_failure_sample(
            FailureSample(
                sample_id=f"bp-timeout-{bp_session.session_id[:12]}",
                recorded_at_ns=time.time_ns(),
                reason=DumpStatus.BACKPRESSURE_TIMEOUT.value,
                detail=writer_error or "crash helper write deadline exceeded",
                session_id=bp_session.session_id,
                dump_id=bp_session.dump_id,
                pid=bp_identity.pid,
                process_instance_id=bp_identity.process_instance_id,
                collector_generation=coordinator.generation,
                source="pipe-lab",
            )
        )
        _check(
            checks,
            "backpressure-pipe-reader-finishes-and-session-is-terminal",
            not bp_handle.thread.is_alive()
            and bp_session.status.value in {"quarantined", "complete"},
            reader_alive=bp_handle.thread.is_alive(),
            session_status=bp_session.status.value,
            reader_error=service.errors.get("pipe-backpressure"),
        )
        bp_failure_files = list(
            coordinator.store.quarantine_dir.glob(f"{bp_session.dump_id}.failure.json")
        )
        _check(checks, "backpressure-session-has-isolation-marker", bool(bp_failure_files))

        service.join_all(timeout=2)
        elapsed_ms = (time.perf_counter() - started_at) * 1000.0
        resource_snapshot = coordinator.resource_snapshot()
        _check(
            checks,
            "pipe-lab-memory-accounting-within-limits",
            resource_snapshot["pipe_references"]["items"] <= coordinator.limits.max_pipe_references
            and resource_snapshot["failed_samples"]["items"] <= coordinator.limits.max_failed_samples
            and resource_snapshot["wait_queue"]["items"] <= coordinator.limits.max_wait_queue_items,
            resource=resource_snapshot,
        )
        return {
            "schema": "coredump-pipe-lab/v1",
            "root": str(root),
            "all_passed": True,
            "elapsed_ms": round(elapsed_ms, 3),
            "checks": checks,
            "concurrent_audits": concurrent_audits,
            "resource_snapshot": resource_snapshot,
            "reader_errors": dict(service.errors),
            "backpressure_writer_error": writer_error,
        }
    finally:
        coordinator.close()
