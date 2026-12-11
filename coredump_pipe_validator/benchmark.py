"""Real local write throughput, P99 and restart-recovery benchmarks."""

from __future__ import annotations

import os
import resource
import tempfile
import time
from pathlib import Path
from typing import Any

from .collector import DumpCoordinator
from .limits import SLOThresholds
from .metrics import percentile
from .models import BlockFrame, ProcessIdentity
from .scenarios import BOOT_ID, REQUIRED_SECTIONS, send_section_frame


def _write_all_fd(fd: int, payload: bytes) -> None:
    view = memoryview(payload)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short benchmark write")
        view = view[written:]


def _p99_ns(values: list[int]) -> float:
    return percentile(sorted(float(value) for value in values), 0.99)


def run_write_benchmark(
    *,
    rounds: int = 5,
    blocks: int = 64,
    block_size: int = 262_144,
    root: str | Path | None = None,
    thresholds: SLOThresholds | None = None,
) -> dict[str, Any]:
    thresholds = thresholds or SLOThresholds()
    root = Path(root or tempfile.mkdtemp(prefix="coredump-bench-"))
    payload = (b"CDP-PIPE-BENCHMARK-PAYLOAD-" * ((block_size // 27) + 1))[:block_size]
    round_reports: list[dict[str, Any]] = []

    for round_index in range(rounds):
        round_dir = root / f"round-{round_index:02d}"
        round_dir.mkdir(parents=True, exist_ok=True)
        baseline_path = round_dir / "baseline-raw.bin"
        baseline_latencies: list[int] = []
        started = time.perf_counter_ns()
        baseline_fd = os.open(baseline_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            for _ in range(blocks):
                t0 = time.perf_counter_ns()
                _write_all_fd(baseline_fd, payload)
                baseline_latencies.append(time.perf_counter_ns() - t0)
            os.fsync(baseline_fd)
        finally:
            os.close(baseline_fd)
        baseline_elapsed_ns = time.perf_counter_ns() - started

        coordinator = DumpCoordinator(round_dir / "collector")
        identity_value = ProcessIdentity(
            pid=9000 + round_index,
            start_time_ns=9_000_000_000 + round_index * 1_000_000,
            boot_id=BOOT_ID,
            crash_id=f"bench-{round_index:02d}",
        )
        session = coordinator.open_session(identity_value)
        coordinator.begin_session_frame(session)
        for index, section_kind in enumerate(REQUIRED_SECTIONS, start=1):
            send_section_frame(coordinator, session, identity_value, section_kind, index)
        safe_latencies: list[int] = []
        started = time.perf_counter_ns()
        for sequence in range(1, blocks + 1):
            frame = BlockFrame(
                sequence=sequence,
                kind="section",
                section="memory",
                payload=payload,
                identity=identity_value,
                metadata={"encoding": "binary", "block_index": sequence},
            )
            t0 = time.perf_counter_ns()
            coordinator.accept_frame(session, frame)
            safe_latencies.append(time.perf_counter_ns() - t0)
        safe_elapsed_ns = time.perf_counter_ns() - started
        coordinator.end_session_frame(session)
        commit_result = coordinator.commit_session(session.session_id)
        coordinator.close()
        if not commit_result.ok:
            raise RuntimeError(f"benchmark commit failed: {commit_result.reasons}")

        bytes_written = blocks * block_size
        baseline_throughput = bytes_written / (baseline_elapsed_ns / 1_000_000_000)
        safe_throughput = bytes_written / (safe_elapsed_ns / 1_000_000_000)
        baseline_p99 = _p99_ns(baseline_latencies)
        safe_p99 = _p99_ns(safe_latencies)
        round_report = {
            "round": round_index,
            "blocks": blocks,
            "block_size_bytes": block_size,
            "payload_bytes": bytes_written,
            "baseline_elapsed_ms": round(baseline_elapsed_ns / 1_000_000, 3),
            "safe_elapsed_ms": round(safe_elapsed_ns / 1_000_000, 3),
            "baseline_throughput_mib_s": round(baseline_throughput / (1024 * 1024), 3),
            "safe_throughput_mib_s": round(safe_throughput / (1024 * 1024), 3),
            "throughput_ratio": round(safe_throughput / baseline_throughput, 6),
            "baseline_p99_ms": round(baseline_p99 / 1_000_000, 4),
            "safe_p99_ms": round(safe_p99 / 1_000_000, 4),
            "p99_ratio": round(safe_p99 / baseline_p99 if baseline_p99 else 1.0, 6),
            "dump_path": commit_result.dump_path,
        }
        round_reports.append(round_report)

    throughput_ratios = sorted(item["throughput_ratio"] for item in round_reports)
    p99_ratios = sorted(item["p99_ratio"] for item in round_reports)
    median_throughput_ratio = percentile(throughput_ratios, 0.5)
    median_p99_ratio = percentile(p99_ratios, 0.5)
    min_throughput_ratio = min(throughput_ratios)
    max_p99_ratio = max(p99_ratios)
    passed = (
        median_throughput_ratio >= thresholds.throughput_ratio_min
        and median_p99_ratio <= thresholds.p99_ratio_max
    )
    return {
        "schema": "coredump-pipe-benchmark/v1",
        "root": str(root),
        "configuration": {
            "rounds": rounds,
            "blocks_per_round": blocks,
            "block_size_bytes": block_size,
            "payload_bytes_per_round": blocks * block_size,
        },
        "thresholds": thresholds.as_dict(),
        "rounds": round_reports,
        "aggregate": {
            "median_throughput_ratio": round(median_throughput_ratio, 6),
            "min_throughput_ratio": round(min_throughput_ratio, 6),
            "median_p99_ratio": round(median_p99_ratio, 6),
            "max_p99_ratio": round(max_p99_ratio, 6),
        },
        "gates": {
            "throughput_at_least_75pct_baseline": {
                "pass": median_throughput_ratio >= thresholds.throughput_ratio_min,
                "actual": round(median_throughput_ratio, 6),
                "threshold": thresholds.throughput_ratio_min,
            },
            "p99_increase_at_most_20pct": {
                "pass": median_p99_ratio <= thresholds.p99_ratio_max,
                "actual": round(median_p99_ratio, 6),
                "threshold": thresholds.p99_ratio_max,
            },
        },
        "passed": passed,
        "process_max_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
    }


def run_recovery_benchmark(*, restarts: int = 12, root: str | Path | None = None) -> dict[str, Any]:
    root = Path(root or tempfile.mkdtemp(prefix="coredump-recovery-bench-"))
    coordinator = DumpCoordinator(root / "collector")
    timings: list[float] = []
    try:
        for index in range(restarts):
            identity_value = ProcessIdentity(
                pid=9100 + index,
                start_time_ns=9_100_000_000 + index,
                boot_id=BOOT_ID,
                crash_id=f"recovery-{index:02d}",
            )
            session = coordinator.open_session(identity_value)
            coordinator.begin_session_frame(session)
            from .scenarios import send_section_frame

            send_section_frame(coordinator, session, identity_value, "stack", 1)
            report = coordinator.restart(reason=f"recovery-benchmark-{index}")
            timings.append(report.recovery_ms)
    finally:
        coordinator.close()
    ordered = sorted(timings)
    return {
        "schema": "coredump-recovery-benchmark/v1",
        "restarts": restarts,
        "recovery_ms": {
            "p50": round(percentile(ordered, 0.5), 3),
            "p99": round(percentile(ordered, 0.99), 3),
            "max": round(max(timings), 3),
            "samples": [round(value, 3) for value in timings],
        },
        "deadline_ms": 4000.0,
        "passed": max(timings) <= 4000.0,
    }


def run_benchmark_profile(profile: str = "standard") -> dict[str, Any]:
    if profile == "quick":
        write = run_write_benchmark(rounds=2, blocks=32, block_size=64 * 1024)
        recovery = run_recovery_benchmark(restarts=4)
    elif profile == "standard":
        write = run_write_benchmark(rounds=5, blocks=64, block_size=256 * 1024)
        recovery = run_recovery_benchmark(restarts=12)
    elif profile == "full":
        write = run_write_benchmark(rounds=7, blocks=128, block_size=1024 * 1024)
        recovery = run_recovery_benchmark(restarts=24)
    else:
        raise ValueError(f"unknown benchmark profile: {profile}")
    return {"write": write, "recovery": recovery, "passed": write["passed"] and recovery["passed"]}


def run_io_smoke(*, blocks: int = 8, block_size: int = 64 * 1024) -> dict[str, Any]:
    """Small real filesystem/collector smoke used by strict acceptance."""

    import tempfile

    from .scenarios import REQUIRED_SECTIONS, send_section_frame

    with tempfile.TemporaryDirectory(prefix="coredump-io-smoke-") as temporary:
        root = Path(temporary)
        coordinator = DumpCoordinator(root / "collector")
        try:
            identity_value = ProcessIdentity(
                pid=9998,
                start_time_ns=9_998_000_000,
                boot_id=BOOT_ID,
                crash_id="io-smoke",
            )
            session = coordinator.open_session(identity_value)
            coordinator.begin_session_frame(session)
            for index, section_kind in enumerate(REQUIRED_SECTIONS, start=1):
                send_section_frame(coordinator, session, identity_value, section_kind, index)
            payload = b"CDP-IO-SMOKE-" * ((block_size // 13) + 1)
            payload = payload[:block_size]
            for sequence in range(1, blocks + 1):
                frame = BlockFrame(
                    sequence=100 + sequence,
                    kind="section",
                    section="memory",
                    payload=payload,
                    identity=identity_value,
                    metadata={"encoding": "binary"},
                )
                coordinator.accept_frame(session, frame)
            coordinator.end_session_frame(session)
            result = coordinator.commit_session(session.session_id)
            if not result.ok:
                raise RuntimeError(f"IO smoke commit failed: {result.reasons}")
            return {
                "schema": "coredump-io-smoke/v1",
                "completed": True,
                "required_sections": list(REQUIRED_SECTIONS),
                "binary_memory_blocks": blocks,
                "block_size_bytes": block_size,
                "payload_bytes": blocks * block_size,
                "dump_path": result.dump_path,
                "manifest_path": result.manifest_path,
                "process_max_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            }
        finally:
            coordinator.close()
