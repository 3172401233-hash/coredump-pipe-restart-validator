from __future__ import annotations

import unittest

from coredump_pipe_validator.bounded import BoundedMap, BoundedQueue, ByteBudget, RingBuffer
from coredump_pipe_validator.errors import CapacityExceeded
from coredump_pipe_validator.limits import DEFAULT_LIMITS, DEFAULT_SLO


class BoundedContainerTests(unittest.TestCase):
    def test_byte_budget_hard_limit_and_peak(self) -> None:
        budget = ByteBudget(100)
        budget.reserve(40)
        budget.reserve(60)
        self.assertEqual(budget.peak_bytes, 100)
        with self.assertRaises(CapacityExceeded):
            budget.reserve(1)
        budget.release(60)
        budget.reserve(20)
        self.assertEqual(budget.used_bytes, 60)
        self.assertEqual(budget.rejections, 1)

    def test_bounded_queue_count_and_bytes(self) -> None:
        queue = BoundedQueue[bytes](2, 10, name="test-queue")
        queue.put_nowait(b"aa")
        queue.put_nowait(b"bb")
        with self.assertRaises(CapacityExceeded):
            queue.put_nowait(b"ccc")
        self.assertEqual(queue.get_nowait(), b"aa")
        queue.put_nowait(b"c")
        self.assertEqual(len(queue), 2)

    def test_ring_evicts_oldest_by_count(self) -> None:
        ring = RingBuffer[str](3, 10_000, name="test-ring")
        for value in ("a", "b", "c", "d"):
            ring.add(value)
        self.assertEqual(ring.list(), ["b", "c", "d"])
        self.assertEqual(ring.evicted, 1)

    def test_bounded_map_rejects_overflow(self) -> None:
        mapping = BoundedMap[int](1, 10_000, name="test-map")
        mapping.put("a", 1)
        with self.assertRaises(CapacityExceeded):
            mapping.put("b", 2)
        mapping.put("a", 10)
        self.assertEqual(mapping.get("a"), 10)

    def test_default_contract_has_fixed_caps_and_slo(self) -> None:
        self.assertGreater(DEFAULT_LIMITS.max_dump_blocks, 0)
        self.assertGreater(DEFAULT_LIMITS.max_dump_block_bytes, 0)
        self.assertGreater(DEFAULT_LIMITS.max_pipe_references, 0)
        self.assertGreater(DEFAULT_LIMITS.max_wait_queue_items, 0)
        self.assertGreater(DEFAULT_LIMITS.max_failed_samples, 0)
        self.assertEqual(DEFAULT_LIMITS.recovery_deadline_ms, 4_000)
        self.assertEqual(DEFAULT_SLO.throughput_ratio_min, 0.75)
        self.assertEqual(DEFAULT_SLO.p99_ratio_max, 1.20)


if __name__ == "__main__":
    unittest.main()
