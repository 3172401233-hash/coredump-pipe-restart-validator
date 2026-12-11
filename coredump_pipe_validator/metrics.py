"""Small thread-safe counters and latency histograms."""

from __future__ import annotations

import statistics
import threading
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Iterable


def percentile(sorted_values: list[float], ratio: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return float(sorted_values[0])
    position = (len(sorted_values) - 1) * ratio
    lower = int(position)
    upper = min(lower + 1, len(sorted_values) - 1)
    fraction = position - lower
    return sorted_values[lower] * (1.0 - fraction) + sorted_values[upper] * fraction


@dataclass
class Metrics:
    counters: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    latencies_ns: dict[str, list[int]] = field(default_factory=lambda: defaultdict(list))
    _lock: threading.RLock = field(default_factory=threading.RLock, repr=False)

    def increment(self, name: str, value: int = 1) -> None:
        with self._lock:
            self.counters[name] += value

    def record_latency_ns(self, name: str, value_ns: int) -> None:
        with self._lock:
            self.latencies_ns[name].append(max(0, int(value_ns)))

    def timed(self, name: str):
        import time

        class Timer:
            def __enter__(inner):
                inner.start = time.perf_counter_ns()
                return inner

            def __exit__(inner, exc_type, exc, tb):
                self.record_latency_ns(name, time.perf_counter_ns() - inner.start)
                return False

        return Timer()

    def latency_summary(self, name: str) -> dict[str, float | int]:
        with self._lock:
            values = sorted(self.latencies_ns.get(name, []))
        if not values:
            return {"count": 0, "p50_ns": 0, "p99_ns": 0, "max_ns": 0, "mean_ns": 0}
        return {
            "count": len(values),
            "p50_ns": round(percentile(values, 0.50), 3),
            "p99_ns": round(percentile(values, 0.99), 3),
            "max_ns": values[-1],
            "mean_ns": round(statistics.fmean(values), 3),
        }

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            counters = dict(self.counters)
            names = list(self.latencies_ns)
        return {
            "counters": counters,
            "latencies": {name: self.latency_summary(name) for name in names},
        }

    def p99_ms(self, name: str) -> float:
        return float(self.latency_summary(name)["p99_ns"]) / 1_000_000.0

    def p50_ms(self, name: str) -> float:
        return float(self.latency_summary(name)["p50_ns"]) / 1_000_000.0
