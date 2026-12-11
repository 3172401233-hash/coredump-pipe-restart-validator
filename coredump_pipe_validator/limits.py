"""Fixed resource and SLO limits for the coredump collector.

The numbers are deliberate production-shaped budgets.  They are not derived
from a particular host: every in-memory category has both a count and a
byte ceiling, and pressure is rejected or evicted according to the category's
semantics rather than growing without bound.
"""

from __future__ import annotations

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class ResourceLimits:
    """Hard limits for blocks, pipe refs, waiters and failure samples."""

    max_active_sessions: int = 32
    max_session_records: int = 4096
    max_session_registry_bytes: int = 16 * 1024 * 1024
    max_dump_blocks: int = 4096
    max_dump_block_bytes: int = 16 * 1024 * 1024
    max_block_payload_bytes: int = 4 * 1024 * 1024
    max_frame_header_bytes: int = 64 * 1024
    max_pipe_references: int = 128
    max_pipe_reference_bytes: int = 256 * 1024
    max_wait_queue_items: int = 256
    max_wait_queue_bytes: int = 512 * 1024
    max_failed_samples: int = 512
    max_failed_sample_bytes: int = 1024 * 1024
    max_section_bytes: int = 64 * 1024 * 1024
    max_compressed_segment_bytes: int = 16 * 1024 * 1024
    recovery_deadline_ms: float = 4_000.0
    pipe_write_timeout_ms: float = 250.0
    commit_lock_timeout_ms: float = 5_000.0
    max_chaos_seeds: int = 64

    def with_overrides(self, **overrides: object) -> "ResourceLimits":
        return replace(self, **overrides)  # type: ignore[arg-type]

    def as_dict(self) -> dict[str, int | float]:
        return {
            name: getattr(self, name)
            for name in self.__dataclass_fields__
        }


@dataclass(frozen=True)
class SLOThresholds:
    """Acceptance thresholds from the task contract."""

    recovery_max_ms: float = 4_000.0
    throughput_ratio_min: float = 0.75
    p99_ratio_max: float = 1.20
    unaffected_io_max_latency_ms: float = 250.0

    def as_dict(self) -> dict[str, float]:
        return {
            "recovery_max_ms": self.recovery_max_ms,
            "throughput_ratio_min": self.throughput_ratio_min,
            "p99_ratio_max": self.p99_ratio_max,
            "unaffected_io_max_latency_ms": self.unaffected_io_max_latency_ms,
        }


DEFAULT_LIMITS = ResourceLimits()
DEFAULT_SLO = SLOThresholds()
