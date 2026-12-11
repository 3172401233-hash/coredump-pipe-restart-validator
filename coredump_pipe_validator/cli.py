"""Command-line entry point for the coredump pipe validator."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .acceptance import run_acceptance
from .benchmark import run_benchmark_profile
from .pipe_lab import run_real_pipe_lab
from .performance_model import run_performance_model
from .scenarios import run_canonical_incident


def _print_json(payload: object) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2, default=str))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="coredump-pipe-validator",
        description="Validate generation-fenced coredump pipe restart safety and SLOs.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    demo = subparsers.add_parser("demo", help="run the canonical incident drill")
    demo.add_argument("--output", type=Path, default=None)

    acceptance = subparsers.add_parser("acceptance", help="run all strict acceptance gates")
    acceptance.add_argument("--profile", choices=("quick", "standard", "full"), default="standard")
    acceptance.add_argument("--seeds", type=int, default=None)
    acceptance.add_argument("--chaos-operations", type=int, default=None)
    acceptance.add_argument("--output", type=Path, default=Path("artifacts/coredump-pipe-acceptance.json"))
    acceptance.add_argument("--strict", action="store_true", help="exit non-zero on any failed gate")

    lab = subparsers.add_parser("pipe-lab", help="run the real OS pipe/thread lab")
    lab.add_argument("--output", type=Path, default=None)

    performance = subparsers.add_parser("performance", help="run deterministic SLO model")
    performance.add_argument("--output", type=Path, default=None)

    benchmark = subparsers.add_parser("benchmark", help="run real filesystem write benchmark")
    benchmark.add_argument("--profile", choices=("quick", "standard", "full"), default="standard")
    benchmark.add_argument("--output", type=Path, default=None)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "demo":
        report = run_canonical_incident()
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")
        _print_json(
            {
                "all_passed": report["all_passed"],
                "checks": len(report["checks"]),
                "root": report["root"],
                "restart": report["restart"],
                "unaffected_io_ms": report["unaffected_io_ms"],
                "naive_negative_control_passes": report["naive_negative_control"]["negative_control_passes"],
            }
        )
        return 0 if report["all_passed"] else 1

    if args.command == "acceptance":
        report = run_acceptance(
            profile=args.profile,
            seeds=args.seeds,
            chaos_operations=args.chaos_operations,
            output=args.output,
        )
        summary = report["gate_summary"]
        print(
            f"acceptance {report['overallPassed'] and 'PASS' or 'FAIL'}: "
            f"{summary['passed']}/{summary['total']} gates passed, "
            f"{summary['stages_passed']}/{summary['stages_total']} stages, "
            f"{report['duration_ms']} ms"
        )
        if args.output is not None:
            print(f"report written to {args.output}")
        if args.strict and not report["overallPassed"]:
            for gate in report["gates"]:
                if not gate["pass"]:
                    print(f"FAILED {gate['category']}/{gate['name']}: {gate.get('actual')}", file=sys.stderr)
            return 1
        return 0

    if args.command == "pipe-lab":
        report = run_real_pipe_lab()
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")
        _print_json({"all_passed": report["all_passed"], "checks": len(report["checks"]), "elapsed_ms": report["elapsed_ms"]})
        return 0 if report["all_passed"] else 1

    if args.command == "performance":
        report = run_performance_model()
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        _print_json({"passed": report["passed"], "ratios": report["ratios"], "gates": report["gates"]})
        return 0 if report["passed"] else 1

    if args.command == "benchmark":
        report = run_benchmark_profile(args.profile)
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")
        _print_json(report)
        return 0 if report["passed"] else 1

    parser.error(f"unknown command {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
