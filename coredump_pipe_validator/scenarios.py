"""End-to-end deterministic incident drills and chaos invariants."""

from __future__ import annotations

import hashlib
import json
import random
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .collector import DumpCoordinator
from .errors import CapacityExceeded, LeaseFencedError
from .limits import ResourceLimits
from .models import (
    BlockFrame,
    CommitResult,
    DumpStatus,
    FailureSample,
    ProcessIdentity,
    canonical_json,
    crc32_hex,
    sha256_hex,
)
from .naive import run_naive_incident
from .protocol import CoreSection, build_core_blob, compress_segments
from .verifier import audit_complete_dump, audit_quarantine_file

BOOT_ID = "boot-coredump-pipe-validator-79783"
REQUIRED_SECTIONS = ("header", "stack", "memory_map", "threads")


@dataclass
class Check:
    name: str
    ok: bool
    detail: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {"name": self.name, "ok": self.ok, **self.detail}


def check(checks: list[Check], name: str, condition: bool, **detail: Any) -> bool:
    checks.append(Check(name=name, ok=bool(condition), detail=detail))
    if not condition:
        raise AssertionError(f"scenario check failed: {name}: {detail}")
    return True


def identity(pid: int, start_ns: int, crash_id: str) -> ProcessIdentity:
    return ProcessIdentity(
        pid=pid,
        start_time_ns=start_ns,
        boot_id=BOOT_ID,
        crash_id=crash_id,
    )


def section_payload(identity_value: ProcessIdentity, kind: str, variant: int = 0) -> dict[str, Any]:
    instance = identity_value.process_instance_id
    if kind == "header":
        return {
            "kind": kind,
            "identity": identity_value.as_dict(),
            "signal": 11,
            "program": "/usr/bin/crash-service",
            "build": f"build-{variant}",
            "instance_marker": f"HEADER-{instance}-{variant}",
        }
    if kind == "stack":
        return {
            "kind": kind,
            "identity": identity_value.as_dict(),
            "frames": [
                {"pc": 0x401000 + variant * 16, "symbol": f"crash_work_{instance[:6]}"},
                {"pc": 0x401120 + variant * 16, "symbol": "handle_pipe_block"},
                {"pc": 0x7F0000 + variant * 16, "symbol": "libc_write"},
            ],
            "instance_marker": f"STACK-{instance}-{variant}",
        }
    if kind == "memory_map":
        return {
            "kind": kind,
            "identity": identity_value.as_dict(),
            "mappings": [
                {"start": 0x400000, "end": 0x402000, "path": "/usr/bin/crash-service"},
                {"start": 0x7F0000000000 + variant * 0x1000, "end": 0x7F0000001000, "path": "/lib/x86_64-linux-gnu/libc.so.6"},
            ],
            "instance_marker": f"MAPS-{instance}-{variant}",
        }
    if kind == "threads":
        return {
            "kind": kind,
            "identity": identity_value.as_dict(),
            "threads": [
                {"tid": identity_value.pid, "state": "R", "name": "crash-main"},
                {"tid": identity_value.pid + 100, "state": "S", "name": "pipe-reader"},
            ],
            "instance_marker": f"THREADS-{instance}-{variant}",
        }
    return {
        "kind": kind,
        "identity": identity_value.as_dict(),
        "chunks": [{"address": 0x500000 + variant, "data": f"MEM-{instance}"}],
        "instance_marker": f"MEMORY-{instance}-{variant}",
    }


def core_sections(identity_value: ProcessIdentity, variant: int = 0) -> list[CoreSection]:
    return [
        CoreSection(kind, section_payload(identity_value, kind, variant))
        for kind in REQUIRED_SECTIONS
    ]


def send_section_frame(
    coordinator: DumpCoordinator,
    session: Any,
    identity_value: ProcessIdentity,
    kind: str,
    sequence: int,
    *,
    variant: int = 0,
) -> BlockFrame:
    payload = canonical_json(section_payload(identity_value, kind, variant))
    frame = BlockFrame(
        sequence=sequence,
        kind="section",
        section=kind,
        payload=payload,
        identity=identity_value,
    )
    coordinator.accept_frame(session, frame)
    return frame


def send_raw_core(
    coordinator: DumpCoordinator,
    identity_value: ProcessIdentity,
    *,
    variant: int = 0,
    session: Any | None = None,
    include_memory: bool = False,
    finish: bool = True,
) -> Any:
    session = session or coordinator.open_session(identity_value)
    coordinator.begin_session_frame(session)
    kinds = list(REQUIRED_SECTIONS)
    if include_memory:
        kinds.append("memory")
    for index, kind in enumerate(kinds, start=1):
        send_section_frame(coordinator, session, identity_value, kind, index, variant=variant)
    if finish:
        coordinator.end_session_frame(session)
    return session


def send_compressed_core(
    coordinator: DumpCoordinator,
    identity_value: ProcessIdentity,
    *,
    segment_size: int = 256,
    variant: int = 0,
    session: Any | None = None,
    segments_to_send: int | None = None,
    truncate_last_bytes: int = 0,
    finish: bool = True,
) -> tuple[Any, bytes, list[dict[str, Any]]]:
    session = session or coordinator.open_session(identity_value)
    coordinator.begin_session_frame(session)
    blob = build_core_blob(core_sections(identity_value, variant))
    segments = compress_segments(blob, segment_size=segment_size)
    count = len(segments)
    send_count = count if segments_to_send is None else min(segments_to_send, count)
    for index in range(send_count):
        segment = dict(segments[index])
        compressed = segment["compressed"]
        if index == send_count - 1 and truncate_last_bytes:
            compressed = compressed[: max(0, len(compressed) - truncate_last_bytes)]
        metadata = {
            "index": index,
            "uncompressed_len": segment["uncompressed_len"],
            "crc32": crc32_hex(compressed),
            "sha256": sha256_hex(compressed),
            "segment_count": count,
            "final": finish and index == count - 1,
            "blob_sha256": sha256_hex(blob),
        }
        frame = BlockFrame(
            sequence=100 + index,
            kind="compressed_segment",
            payload=compressed,
            identity=identity_value,
            metadata=metadata,
        )
        coordinator.accept_frame(session, frame)
    if finish and send_count == count:
        coordinator.end_session_frame(session)
    return session, blob, segments


def run_canonical_incident(root: str | Path | None = None) -> dict[str, Any]:
    root = Path(root or tempfile.mkdtemp(prefix="coredump-canonical-"))
    coordinator = DumpCoordinator(root / "collector")
    checks: list[Check] = []
    try:
        identity_a = identity(4242, 3_384_350_000, "a-0001")
        session_a = coordinator.open_session(identity_a)
        coordinator.begin_session_frame(session_a)
        send_section_frame(coordinator, session_a, identity_a, "header", 1)
        send_section_frame(coordinator, session_a, identity_a, "stack", 2)
        a_dump_id = session_a.dump_id

        restart_report = coordinator.restart(reason="collector-restart-during-write")
        check(checks, "restart-recovers-within-4s", restart_report.within_deadline,
              recovery_ms=restart_report.recovery_ms, deadline_ms=4000)
        check(checks, "restart-advances-collector-generation",
              restart_report.generation_after == 2 and restart_report.generation_before == 1,
              report=restart_report.as_dict())
        check(checks, "old-inflight-dump-quarantined",
              session_a.status.value == "quarantined" and Path(session_a.failure_path).exists(),
              failure_path=session_a.failure_path, dump_id=a_dump_id)
        a_failure_audit = audit_quarantine_file(session_a.failure_path)
        check(checks, "old-partial-marked-explicitly-incomplete",
              a_failure_audit["explicit_incomplete_marker"] and a_failure_audit["reason"] == "interrupted",
              audit=a_failure_audit)

        stale_write_blocked = False
        stale_accept_blocked = False
        try:
            session_a.writer.write_all(b"STALE-OLD-OFFSET-WRITE")
        except LeaseFencedError:
            stale_write_blocked = True
        try:
            stale_frame = BlockFrame(sequence=999, kind="section", section="stack",
                                     payload=b"stale", identity=identity_a)
            coordinator.accept_frame(session_a, stale_frame)
        except LeaseFencedError:
            stale_accept_blocked = True
        check(checks, "closed-old-writer-is-fenced", stale_write_blocked and stale_accept_blocked)
        check(checks, "old-spool-path-moved-away", not session_a.data_path.exists(),
              old_path=str(session_a.data_path))

        identity_b = identity(4242, 20_173_952_000, "b-0002")
        session_b = send_raw_core(coordinator, identity_b, variant=1)
        result_b = coordinator.commit_session(session_b.session_id)
        check(checks, "reused-pid-new-instance-commits", result_b.ok, result=result_b.__dict__)
        audit_b = audit_complete_dump(result_b.dump_path, result_b.manifest_path)
        check(checks, "new-dump-passes-full-audit", audit_b["all_passed"], audit=audit_b)
        check(checks, "new-dump-uses-new-process-instance",
              audit_b["process_instance_id"] == identity_b.process_instance_id
              and audit_b["process_instance_id"] != identity_a.process_instance_id,
              instance_a=identity_a.process_instance_id,
              instance_b=identity_b.process_instance_id)
        check(checks, "new-dump-binds-new-collector-generation",
              audit_b["collector_generation"] == 2)
        b_bytes = Path(result_b.dump_path).read_bytes()
        check(checks, "new-file-contains-only-instance-b",
              identity_b.process_instance_id.encode() in b_bytes
              and identity_a.process_instance_id.encode() not in b_bytes,
              dump=result_b.dump_path)
        b_hash_before = hashlib.sha256(b_bytes).hexdigest()

        identity_c = identity(4243, 11_111_111_111, "c-0003")
        session_c, _blob_c, segments_c = send_compressed_core(
            coordinator, identity_c, segment_size=128, segments_to_send=2, finish=False
        )
        result_c = coordinator.commit_session(session_c.session_id)
        c_failure = audit_quarantine_file(result_c.failure_path)
        complete_c = list((coordinator.store.complete_dir).glob(f"{session_c.dump_id}*"))
        check(checks, "partial-compressed-segments-are-not-committed",
              not result_c.ok and c_failure["complete"] is False and c_failure["reason"] == "incomplete"
              and not complete_c,
              result=result_c.__dict__, failure=c_failure, complete_matches=[str(p) for p in complete_c],
              segments_declared=len(segments_c))

        identity_d = identity(4244, 12_222_222_222, "d-0004")
        session_d, _blob_d, _segments_d = send_compressed_core(
            coordinator, identity_d, segment_size=1024, truncate_last_bytes=4, finish=True
        )
        result_d = coordinator.commit_session(session_d.session_id)
        d_failure = audit_quarantine_file(result_d.failure_path)
        check(checks, "truncated-compressed-segment-is-corrupt-isolated",
              not result_d.ok and d_failure["complete"] is False and d_failure["reason"] == "corrupt",
              result=result_d.__dict__, failure=d_failure)

        faults = coordinator.store.faults
        identity_e = identity(5001, 5_001_000_000, "e-0005")
        session_e = coordinator.open_session(identity_e)
        faults.inject_disk_full_after(session_e.session_id, bytes_before_failure=8)
        disk_full_seen = False
        try:
            send_section_frame(coordinator, session_e, identity_e, "memory", 1, variant=9)
        except Exception as exc:  # noqa: BLE001 - scenario explicitly consumes fault
            disk_full_seen = type(exc).__name__ in {"DiskFullError", "StorageError"}
        sample_e = coordinator.quarantine_session(
            session_e,
            reason=DumpStatus.DISK_FULL,
            detail="injected ENOSPC while writing crash E block",
        )
        e_failure = audit_quarantine_file(session_e.failure_path)
        check(checks, "disk-full-failure-is-classified-and-isolated",
              disk_full_seen and e_failure["reason"] == "disk_full" and e_failure["complete"] is False,
              sample=sample_e.as_dict(), audit=e_failure)

        service_dir = root / "service"
        service_dir.mkdir(exist_ok=True)
        normal_path = service_dir / "normal-io.txt"
        normal_payload = ("unaffected-service-io-" * 64).encode("utf-8")
        identity_f = identity(5002, 5_002_000_000, "f-0006")
        started_io = time.perf_counter()
        normal_path.write_bytes(normal_payload)
        read_back = normal_path.read_bytes()
        session_f = send_raw_core(coordinator, identity_f, variant=2)
        result_f = coordinator.commit_session(session_f.session_id)
        unaffected_io_ms = (time.perf_counter() - started_io) * 1000.0
        audit_f = audit_complete_dump(result_f.dump_path, result_f.manifest_path)
        check(checks, "other-crash-and-normal-service-io-continue",
              read_back == normal_payload and result_f.ok and audit_f["all_passed"]
              and unaffected_io_ms <= 250.0,
              unaffected_io_ms=round(unaffected_io_ms, 3), audit=audit_f)

        identity_g = identity(6001, 6_001_000_000, "g-0007")
        session_g = send_raw_core(coordinator, identity_g, variant=3)
        before_commits = coordinator.metrics.counters.get("dumps_committed", 0)
        barrier = threading.Barrier(4)
        concurrent_results: list[CommitResult] = []
        concurrent_errors: list[BaseException] = []

        def commit_worker() -> None:
            barrier.wait()
            try:
                concurrent_results.append(coordinator.commit_session(session_g.session_id))
            except BaseException as exc:  # noqa: BLE001 - collect for assertion
                concurrent_errors.append(exc)

        threads = [threading.Thread(target=commit_worker) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
        result_g = concurrent_results[0] if concurrent_results else None
        after_commits = coordinator.metrics.counters.get("dumps_committed", 0)
        audit_g = audit_complete_dump(session_g.final_path, session_g.manifest_path) if session_g.final_path else None
        check(checks, "concurrent-consumers-commit-exactly-once",
              not concurrent_errors and len(concurrent_results) == 4
              and all(result.ok for result in concurrent_results)
              and session_g.commit_attempts == 1
              and after_commits - before_commits == 1
              and audit_g is not None and audit_g["all_passed"],
              errors=[repr(exc) for exc in concurrent_errors],
              commit_attempts=session_g.commit_attempts,
              committed_delta=after_commits - before_commits,
              audit=audit_g)

        resource_snapshot = coordinator.resource_snapshot()
        check(checks, "all-memory-containers-stay-within-fixed-limits",
              resource_snapshot["failed_samples"]["items"] <= coordinator.limits.max_failed_samples
              and resource_snapshot["pipe_references"]["items"] <= coordinator.limits.max_pipe_references
              and resource_snapshot["wait_queue"]["items"] <= coordinator.limits.max_wait_queue_items
              and resource_snapshot["dump_blocks"]["index"]["items"] <= coordinator.limits.max_dump_blocks,
              resource=resource_snapshot)
        b_hash_after = hashlib.sha256(Path(result_b.dump_path).read_bytes()).hexdigest()
        check(checks, "new-dump-remains-unmodified-after-later-failures",
              b_hash_after == b_hash_before, before=b_hash_before, after=b_hash_after)

        naive_report = run_naive_incident(root / "negative-control")
        check(checks, "naive-negative-control-reproduces-all-incident-modes",
              naive_report["negative_control_passes"], naive=naive_report)

        return {
            "root": str(root),
            "all_passed": all(item.ok for item in checks),
            "checks": [item.as_dict() for item in checks],
            "restart": restart_report.as_dict(),
            "committed_dumps": [
                {"dump_id": result_b.dump_id, "path": result_b.dump_path, "instance": identity_b.process_instance_id},
                {"dump_id": result_f.dump_id, "path": result_f.dump_path, "instance": identity_f.process_instance_id},
                {"dump_id": result_g.dump_id, "path": result_g.dump_path, "instance": identity_g.process_instance_id},
            ],
            "resource_snapshot": resource_snapshot,
            "naive_negative_control": naive_report,
            "unaffected_io_ms": round(unaffected_io_ms, 3),
        }
    finally:
        coordinator.close()

def run_resource_boundary_drill() -> dict[str, Any]:
    root = Path(tempfile.mkdtemp(prefix="coredump-boundary-"))
    limits = ResourceLimits(
        max_active_sessions=2,
        max_pipe_references=2,
        max_pipe_reference_bytes=2048,
        max_wait_queue_items=2,
        max_wait_queue_bytes=4096,
        max_failed_samples=3,
        max_failed_sample_bytes=4096,
        max_dump_blocks=2,
        max_dump_block_bytes=4096,
    )
    coordinator = DumpCoordinator(root / "collector", limits=limits)
    checks: list[Check] = []
    try:
        coordinator.register_pipe_ref("pipe-1", 1001, "session-1")
        coordinator.register_pipe_ref("pipe-2", 1002, "session-2")
        pipe_cap = False
        try:
            coordinator.register_pipe_ref("pipe-3", 1003, "session-3")
        except CapacityExceeded:
            pipe_cap = True
        check(checks, "pipe-reference-count-cap", pipe_cap and len(coordinator.pipe_refs) == 2)

        coordinator.register_waiter("commit", "session-1")
        coordinator.register_waiter("commit", "session-2")
        wait_cap = False
        try:
            coordinator.register_waiter("commit", "session-3")
        except CapacityExceeded:
            wait_cap = True
        check(checks, "wait-queue-count-cap", wait_cap and len(coordinator.wait_queue) == 2)

        for index in range(5):
            sample = FailureSample(
                sample_id=f"failure-{index}",
                recorded_at_ns=time.time_ns(),
                reason="incomplete",
                detail=f"boundary sample {index} " + ("x" * 80),
                session_id=f"s-{index}",
                dump_id=f"d-{index}",
                pid=index,
            )
            coordinator.add_failure_sample(sample)
        check(checks, "failed-sample-ring-evicts-oldest",
              len(coordinator.failure_samples) == 3
              and coordinator.failure_samples.evicted == 2
              and coordinator.failure_samples.list()[0].sample_id == "failure-2",
              snapshot=coordinator.failure_samples.snapshot())

        block_cap = False
        coordinator.blocks.reserve(128)
        coordinator.blocks.reserve(128)
        try:
            coordinator.blocks.reserve(128)
        except CapacityExceeded:
            block_cap = True
        check(checks, "dump-block-count-cap", block_cap and coordinator.blocks.rejections == 1)

        identity_1 = identity(7001, 7_001_000_000, "boundary-1")
        identity_2 = identity(7002, 7_002_000_000, "boundary-2")
        coordinator.open_session(identity_1)
        coordinator.open_session(identity_2)
        session_cap = False
        try:
            coordinator.open_session(identity(7003, 7_003_000_000, "boundary-3"))
        except CapacityExceeded:
            session_cap = True
        check(checks, "active-session-count-cap", session_cap)

        snapshot = coordinator.resource_snapshot()
        check(checks, "boundary-snapshot-reported", all(item.ok for item in checks),
              resource=snapshot)
        return {
            "root": str(root),
            "all_passed": True,
            "checks": [item.as_dict() for item in checks],
            "resource_snapshot": snapshot,
        }
    finally:
        coordinator.close()


def run_chaos(seeds: int = 16, operations_per_seed: int = 20) -> dict[str, Any]:
    seed_reports = []
    total_committed = 0
    total_quarantined = 0
    for seed in range(seeds):
        rng = random.Random(20261211 + seed)
        root = Path(tempfile.mkdtemp(prefix=f"coredump-chaos-{seed}-"))
        coordinator = DumpCoordinator(root / "collector")
        committed = 0
        quarantined = 0
        try:
            for operation in range(operations_per_seed):
                pid = 4000 + rng.randrange(24)
                start_ns = 1_000_000_000 + rng.randrange(10**12)
                crash_id = f"chaos-{seed}-{operation}-{rng.randrange(10**9):09d}"
                identity_value = identity(pid, start_ns, crash_id)
                action = rng.random()
                if action < 0.62:
                    session = send_raw_core(coordinator, identity_value, variant=rng.randrange(8))
                    result = coordinator.commit_session(session.session_id)
                    if not result.ok:
                        raise AssertionError(f"seed {seed} op {operation}: expected complete {result.reasons}")
                    audit = audit_complete_dump(result.dump_path, result.manifest_path)
                    if not audit["all_passed"]:
                        raise AssertionError(f"seed {seed} op {operation}: audit failed {audit}")
                    committed += 1
                elif action < 0.84:
                    session = coordinator.open_session(identity_value)
                    coordinator.begin_session_frame(session)
                    send_section_frame(coordinator, session, identity_value, "header", 1)
                    result = coordinator.commit_session(session.session_id)
                    if result.ok:
                        raise AssertionError(f"seed {seed} op {operation}: partial was committed")
                    if not Path(result.failure_path).exists():
                        raise AssertionError(f"seed {seed} op {operation}: missing failure marker")
                    quarantined += 1
                else:
                    report = coordinator.restart(reason=f"chaos-restart-{seed}-{operation}")
                    if not report.within_deadline:
                        raise AssertionError(f"seed {seed} op {operation}: slow restart {report.recovery_ms}")
                    for sample in report.samples:
                        if not Path(
                            coordinator.store.quarantine_dir / f"{sample.dump_id}.failure.json"
                        ).exists():
                            raise AssertionError("restart sample lacks quarantine marker")
            final_restart = coordinator.restart(reason=f"chaos-final-{seed}")
            if not final_restart.within_deadline:
                raise AssertionError("final chaos restart exceeded deadline")
        finally:
            coordinator.close()
        total_committed += committed
        total_quarantined += quarantined
        seed_reports.append(
            {
                "seed": seed,
                "operations": operations_per_seed,
                "committed": committed,
                "quarantined": quarantined,
                "restarts": coordinator.metrics.counters.get("collector_restarts", 0),
                "root": str(root),
                "passed": True,
            }
        )
    return {
        "seeds": seeds,
        "operations_per_seed": operations_per_seed,
        "total_operations": seeds * operations_per_seed,
        "total_committed": total_committed,
        "total_quarantined": total_quarantined,
        "seed_reports": seed_reports,
        "all_passed": True,
    }
