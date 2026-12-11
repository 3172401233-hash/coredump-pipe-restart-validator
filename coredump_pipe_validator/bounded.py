"""Bounded accounting containers used by the reference collector."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Generic, Iterable, Iterator, TypeVar

from .errors import CapacityExceeded

T = TypeVar("T")


def estimated_bytes(value: Any) -> int:
    """Return a conservative accounting estimate for common record types."""

    if isinstance(value, (bytes, bytearray, memoryview)):
        return len(value)
    if isinstance(value, str):
        return len(value.encode("utf-8", errors="replace"))
    if isinstance(value, dict):
        return sum(estimated_bytes(k) + estimated_bytes(v) for k, v in value.items())
    if isinstance(value, (list, tuple, set, frozenset)):
        return sum(estimated_bytes(item) for item in value)
    if hasattr(value, "estimated_bytes"):
        try:
            return int(value.estimated_bytes())
        except Exception:
            pass
    return max(64, len(repr(value).encode("utf-8", errors="replace")))


@dataclass
class ByteBudget:
    """A reserve/release byte counter with a hard ceiling and peak tracking."""

    limit_bytes: int
    used_bytes: int = 0
    peak_bytes: int = 0
    reservations: int = 0
    rejections: int = 0

    def reserve(self, size: int) -> None:
        if size < 0:
            raise ValueError("size must be non-negative")
        if self.used_bytes + size > self.limit_bytes:
            self.rejections += 1
            raise CapacityExceeded(
                f"byte budget exceeded: used={self.used_bytes} "
                f"requested={size} limit={self.limit_bytes}"
            )
        self.used_bytes += size
        self.peak_bytes = max(self.peak_bytes, self.used_bytes)
        self.reservations += 1

    def release(self, size: int) -> None:
        self.used_bytes = max(0, self.used_bytes - size)

    def snapshot(self) -> dict[str, int]:
        return {
            "limit_bytes": self.limit_bytes,
            "used_bytes": self.used_bytes,
            "peak_bytes": self.peak_bytes,
            "reservations": self.reservations,
            "rejections": self.rejections,
        }


class BoundedQueue(Generic[T]):
    """FIFO queue with item-count and approximate-byte limits."""

    def __init__(
        self,
        max_items: int,
        max_bytes: int,
        *,
        item_weight: Callable[[T], int] | None = None,
        name: str = "queue",
    ) -> None:
        if max_items <= 0 or max_bytes <= 0:
            raise ValueError("bounds must be positive")
        self.name = name
        self.max_items = max_items
        self.max_bytes = max_bytes
        self._item_weight = item_weight or estimated_bytes
        self._items: deque[T] = deque()
        self._used_bytes = 0
        self.peak_items = 0
        self.peak_bytes = 0
        self.rejections = 0

    def put_nowait(self, item: T) -> None:
        weight = self._item_weight(item)
        if len(self._items) >= self.max_items or self._used_bytes + weight > self.max_bytes:
            self.rejections += 1
            raise CapacityExceeded(
                f"{self.name} capacity exceeded: items={len(self._items)}/"
                f"{self.max_items}, bytes={self._used_bytes + weight}/{self.max_bytes}"
            )
        self._items.append(item)
        self._used_bytes += weight
        self.peak_items = max(self.peak_items, len(self._items))
        self.peak_bytes = max(self.peak_bytes, self._used_bytes)

    def get_nowait(self) -> T:
        if not self._items:
            raise IndexError(f"{self.name} is empty")
        item = self._items.popleft()
        self._used_bytes -= self._item_weight(item)
        return item

    def drain(self) -> list[T]:
        items = list(self._items)
        self._items.clear()
        self._used_bytes = 0
        return items

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self) -> Iterator[T]:
        return iter(self._items)

    def snapshot(self) -> dict[str, int | str]:
        return {
            "name": self.name,
            "items": len(self._items),
            "max_items": self.max_items,
            "used_bytes": self._used_bytes,
            "max_bytes": self.max_bytes,
            "peak_items": self.peak_items,
            "peak_bytes": self.peak_bytes,
            "rejections": self.rejections,
        }


class RingBuffer(Generic[T]):
    """Lossy ring that evicts oldest records when either bound is reached."""

    def __init__(
        self,
        max_items: int,
        max_bytes: int,
        *,
        item_weight: Callable[[T], int] | None = None,
        name: str = "ring",
    ) -> None:
        self.name = name
        self.max_items = max_items
        self.max_bytes = max_bytes
        self._item_weight = item_weight or estimated_bytes
        self._items: deque[T] = deque()
        self._weights: deque[int] = deque()
        self._used_bytes = 0
        self.evicted = 0
        self.added = 0
        self.peak_items = 0
        self.peak_bytes = 0

    def add(self, item: T) -> T | None:
        weight = self._item_weight(item)
        evicted: T | None = None
        while (
            len(self._items) >= self.max_items
            or self._used_bytes + weight > self.max_bytes
        ) and self._items:
            old = self._items.popleft()
            old_weight = self._weights.popleft()
            self._used_bytes -= old_weight
            self.evicted += 1
            if evicted is None:
                evicted = old
        if self._used_bytes + weight > self.max_bytes:
            raise CapacityExceeded(
                f"{self.name}: single record exceeds byte limit: "
                f"weight={weight} limit={self.max_bytes}"
            )
        self._items.append(item)
        self._weights.append(weight)
        self._used_bytes += weight
        self.added += 1
        self.peak_items = max(self.peak_items, len(self._items))
        self.peak_bytes = max(self.peak_bytes, self._used_bytes)
        return evicted

    def latest(self) -> T | None:
        return self._items[-1] if self._items else None

    def list(self) -> list[T]:
        return list(self._items)

    def __len__(self) -> int:
        return len(self._items)

    def snapshot(self) -> dict[str, int | str]:
        return {
            "name": self.name,
            "items": len(self._items),
            "max_items": self.max_items,
            "used_bytes": self._used_bytes,
            "max_bytes": self.max_bytes,
            "peak_items": self.peak_items,
            "peak_bytes": self.peak_bytes,
            "added": self.added,
            "evicted": self.evicted,
        }


class BoundedMap(Generic[T]):
    """Insertion-ordered map with count and byte ceilings; rejects overflow."""

    def __init__(
        self,
        max_items: int,
        max_bytes: int,
        *,
        value_weight: Callable[[T], int] | None = None,
        name: str = "map",
    ) -> None:
        self.name = name
        self.max_items = max_items
        self.max_bytes = max_bytes
        self._value_weight = value_weight or estimated_bytes
        self._items: dict[str, T] = {}
        self._weights: dict[str, int] = {}
        self._used_bytes = 0
        self.rejections = 0
        self.peak_items = 0
        self.peak_bytes = 0

    def put(self, key: str, value: T) -> None:
        weight = self._value_weight(value)
        if key in self._items:
            old_weight = self._weights[key]
            self._used_bytes -= old_weight
        elif len(self._items) >= self.max_items:
            self.rejections += 1
            raise CapacityExceeded(f"{self.name}: item limit {self.max_items} reached")
        if self._used_bytes + weight > self.max_bytes:
            self.rejections += 1
            if key in self._items:
                self._used_bytes += self._weights[key]
            raise CapacityExceeded(
                f"{self.name}: byte limit {self.max_bytes} reached for {key}"
            )
        self._items[key] = value
        self._weights[key] = weight
        self._used_bytes += weight
        self.peak_items = max(self.peak_items, len(self._items))
        self.peak_bytes = max(self.peak_bytes, self._used_bytes)

    def get(self, key: str) -> T:
        return self._items[key]

    def pop(self, key: str) -> T:
        value = self._items.pop(key)
        weight = self._weights.pop(key)
        self._used_bytes -= weight
        return value

    def contains(self, key: str) -> bool:
        return key in self._items

    def keys(self) -> Iterable[str]:
        return self._items.keys()

    def values(self) -> Iterable[T]:
        return self._items.values()

    def items(self) -> Iterable[tuple[str, T]]:
        return self._items.items()

    def __contains__(self, key: object) -> bool:
        return key in self._items

    def __len__(self) -> int:
        return len(self._items)

    def snapshot(self) -> dict[str, int | str]:
        return {
            "name": self.name,
            "items": len(self._items),
            "max_items": self.max_items,
            "used_bytes": self._used_bytes,
            "max_bytes": self.max_bytes,
            "peak_items": self.peak_items,
            "peak_bytes": self.peak_bytes,
            "rejections": self.rejections,
        }
