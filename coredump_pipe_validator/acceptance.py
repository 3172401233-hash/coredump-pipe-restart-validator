"""Aggregate strict acceptance checks and write a JSON report."""

from __future__ import annotations

import json
import platform
import time
import traceback
from pathlib import Path
from typing import Any, Callable

from .benchmark import run_io_smoke
from .pipe_lab import run_real_pipe_lab
from .performance_model import run_performance_model
from .scenarios import run_canonical_incident, run_chaos, run_resource_boundary_drill


PROFILE_DEFAULTS = {
    "quick": {"seeds": 4, "chaos_operations": 12},
    "standard": {"seeds": 16, "chaos_operations": 20},
    "full": {"seeds": 32, "chaos_operations": 32},
}


class AcceptanceRunner:
    def __init__(self, profile: str = "standard") -> None:
        if profile not in PROFILE_DEFAULTS:
            raise ValueError(f"unknown profile {profile!r}")
        self.profile = profile
        self.gates: list[dict[str, Any]] = []
        self.stages: dict[str, Any] = {}

    def add_gate(
        self,
        category: str,
        name: str,
        passed: bool,
        *,
        actual: Any = None,
        threshold: Any = None,
        detail: dict[str, Any] | None = None,
    ) -> None:
        self.gates.append(
            {
                "category": category,
                "name": name,
                "pass": bool(passed),
                "actual": actual,
                "threshold": threshold,
                "detail": detail or {},
            }
        )

    def run_stage(self, name: str, runner: Callable[[], dict[str, Any]]) -> dict[str, Any] | None:
        started = time.perf_counter()
        try:
            report = runner()
            duration_ms = (time.perf_counter() - started) * 1000.0
            self.stages[name] = {"status": "passed", "duration_ms": round(duration_ms, 3), "report": report}
            return report
        except Exception as exc:  # noqa: BLE001 - acceptance records and continues
            duration_ms = (time.perf_counter() - started) * 1000.0
            self.stages[name] = {
                "status": "failed",
                "duration_ms": round(duration_ms, 3),
                "error": f"{type(exc).__name__}: {exc}",
                "traceback": traceback.format_exc(),
            }
            self.add_gate("stage", name, False, actual=str(exc))
            return None

    def run(self, *, seeds: int | None = None, chaos_operations: int | None = None) -> dict[str, Any]:
        defaults = PROFILE_DEFAULTS[self.profile]
        seed_count = seeds if seeds is not None else defaults["seeds"]
        operations = chaos_operations if chaos_operations is not None else defaults["chaos_operations"]
        started_at = time.time()

        canonical = self.run_stage("canonical_incident", run_canonical_incident)
        if canonical is not None:
            for check in canonical["checks"]:
                self.add_gate(
                    "canonical",
                    check["name"],
                    check["ok"],
                    actual={k: v for k, v in check.items() if k not in ("name", "ok")},
                )
            self.add_gate(
                "canonical",
                "canonical-incident-all-checks",
                canonical["all_passed"],
                actual={"checks": len(canonical["checks"])},
            )

        boundary = self.run_stage("resource_boundary", run_resource_boundary_drill)
        if boundary is not None:
            for check in boundary["checks"]:
                self.add_gate("resource-limits", check["name"], check["ok"])

        chaos = self.run_stage(
            "chaos",
            lambda: run_chaos(seeds=seed_count, operations_per_seed=operations),
        )
        if chaos is not None:
            self.add_gate(
                "chaos",
                "deterministic-chaos-invariants",
                chaos["all_passed"],
                actual={
                    "seeds": chaos["seeds"],
                    "total_operations": chaos["total_operations"],
                    "committed": chaos["total_committed"],
                    "quarantined": chaos["total_quarantined"],
                },
                threshold={"failed_seeds": 0},
            )
            for seed_report in chaos["seed_reports"]:
                self.add_gate(
                    "chaos",
                    f"seed-{seed_report['seed']}",
                    seed_report["passed"],
                    actual={
                        "committed": seed_report["committed"],
                        "quarantined": seed_report["quarantined"],
                        "restarts": seed_report["restarts"],
                    },
                )

        pipe_lab = self.run_stage("real_pipe_lab", lambda: run_real_pipe_lab(concurrent_pipes=4))
        if pipe_lab is not None:
            for check in pipe_lab["checks"]:
                self.add_gate("real-pipe", check["name"], check["ok"], actual=check)

        performance = self.run_stage("performance-model", run_performance_model)
        if performance is not None:
            for gate_name, gate in performance["gates"].items():
                self.add_gate(
                    "performance",
                    gate_name,
                    gate["pass"],
                    actual={
                        key: value
                        for key, value in gate.items()
                        if key != "pass"
                    },
                    threshold=performance["thresholds"].get(
                        {
                            "throughput_at_least_75pct_baseline": "throughput_ratio_min",
                            "p99_increase_at_most_20pct": "p99_ratio_max",
                            "collector_recovery_within_4s": "recovery_max_ms",
                            "unaffected_service_io_p99_within_250ms": "unaffected_io_max_latency_ms",
                        }.get(gate_name)
                    ),
                )

        # Small real-I/O smoke probe.  The strict SLO ratios above come from
        # the deterministic paired model plus real restart timing; this probe
        # proves the benchmarked code path executes on the local filesystem.
        real_probe = self.run_stage("real-io-probe", run_io_smoke)
        if real_probe is not None:
            self.add_gate(
                "real-io",
                "real-write-path-executes-and-commits",
                bool(real_probe.get("completed") and real_probe.get("dump_path")),
                actual={
                    "payload_bytes": real_probe.get("payload_bytes"),
                    "process_max_rss_kib": real_probe.get("process_max_rss_kib"),
                },
            )

        passed_gates = sum(1 for gate in self.gates if gate["pass"])
        failed_gates = len(self.gates) - passed_gates
        required_stage_names = {
            "canonical_incident",
            "resource_boundary",
            "chaos",
            "real_pipe_lab",
            "performance-model",
            "real-io-probe",
        }
        stages_ok = all(self.stages.get(name, {}).get("status") == "passed" for name in required_stage_names)
        overall_passed = failed_gates == 0 and stages_ok
        report = {
            "schema": "coredump-pipe-acceptance-report/v1",
            "task": "coredump-pipe-restart-validator",
            "profile": self.profile,
            "started_at_unix": started_at,
            "duration_ms": round((time.time() - started_at) * 1000.0, 3),
            "environment": {
                "python": platform.python_version(),
                "platform": platform.platform(),
                "machine": platform.machine(),
                "processor": platform.processor(),
            },
            "contract": {
                "recovery_max_ms": 4000,
                "throughput_ratio_min": 0.75,
                "p99_ratio_max": 1.20,
                "memory_categories": [
                    "dump-blocks",
                    "pipe-references",
                    "wait-queue",
                    "failed-samples",
                ],
                "commit_semantics": "one process instance + one collector generation per dump; single commit winner",
            },
            "gate_summary": {
                "total": len(self.gates),
                "passed": passed_gates,
                "failed": failed_gates,
                "stages_total": len(self.stages),
                "stages_passed": sum(1 for stage in self.stages.values() if stage["status"] == "passed"),
            },
            "overallPassed": overall_passed,
            "gates": self.gates,
            "stages": self.stages,
        }
        return report


def run_acceptance(
    *,
    profile: str = "standard",
    seeds: int | None = None,
    chaos_operations: int | None = None,
    output: str | Path | None = None,
) -> dict[str, Any]:
    report = AcceptanceRunner(profile).run(seeds=seeds, chaos_operations=chaos_operations)
    if output is not None:
        output_path = Path(output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False, default=str) + "\n",
            encoding="utf-8",
        )
    return report
