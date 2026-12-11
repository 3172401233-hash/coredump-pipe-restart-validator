"""Domain models and stable identity values."""

from __future__ import annotations

import hashlib
import json
import threading
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class BlockKind(str, Enum):
    SESSION_BEGIN = "session_begin"
    SECTION = "section"
    COMPRESSED_SEGMENT = "compressed_segment"
    SESSION_END = "session_end"


class SectionKind(str, Enum):
    HEADER = "header"
    STACK = "stack"
    MEMORY_MAP = "memory_map"
    THREADS = "threads"
    MEMORY = "memory"


class SessionStatus(str, Enum):
    OPEN = "open"
    COMMITTING = "committing"
    COMPLETE = "complete"
    QUARANTINED = "quarantined"
    FAILED = "failed"
    CLOSED = "closed"


class DumpStatus(str, Enum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"
    CORRUPT = "corrupt"
    INTERRUPTED = "interrupted"
    DISK_FULL = "disk_full"
    BACKPRESSURE_TIMEOUT = "backpressure_timeout"
    IDENTITY_MISMATCH = "identity_mismatch"


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:16]}"


def now_ns() -> int:
    import time

    return time.time_ns()


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def crc32_hex(data: bytes) -> str:
    import zlib

    return f"{zlib.crc32(data) & 0xFFFFFFFF:08x}"


@dataclass(frozen=True)
class ProcessIdentity:
    """Stable identity of one crashed process instance.

    PID alone is intentionally not enough.  ``start_time_ns`` is the process
    start time from ``/proc/<pid>/stat`` relative to the boot clock, while
    ``boot_id`` changes only when the kernel/container boot instance changes.
    ``crash_id`` identifies the individual crash event.
    """

    pid: int
    start_time_ns: int
    boot_id: str
    crash_id: str = field(default_factory=lambda: uuid.uuid4().hex)

    def __post_init__(self) -> None:
        if self.pid <= 0:
            raise ValueError("pid must be positive")
        if self.start_time_ns < 0:
            raise ValueError("start_time_ns must be non-negative")
        if not self.boot_id:
            raise ValueError("boot_id is required")
        instance_material = f"{self.pid}\0{self.start_time_ns}\0{self.boot_id}".encode()
        object.__setattr__(
            self,
            "process_instance_id",
            hashlib.sha256(instance_material).hexdigest()[:16],
        )

    process_instance_id: str = field(init=False, default="")

    @property
    def dump_slug(self) -> str:
        return (
            f"pid{self.pid}-inst{self.process_instance_id[:10]}"
            f"-crash{self.crash_id[:12]}"
        )

    def identity_key(self) -> tuple[int, int, str]:
        return (self.pid, self.start_time_ns, self.boot_id)

    def matches(self, other: "ProcessIdentity | dict[str, Any] | None") -> bool:
        if other is None:
            return False
        if isinstance(other, ProcessIdentity):
            return self.identity_key() == other.identity_key()
        return (
            int(other.get("pid", -1)) == self.pid
            and int(other.get("start_time_ns", -1)) == self.start_time_ns
            and str(other.get("boot_id", "")) == self.boot_id
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "start_time_ns": self.start_time_ns,
            "boot_id": self.boot_id,
            "crash_id": self.crash_id,
            "process_instance_id": self.process_instance_id,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProcessIdentity":
        return cls(
            pid=int(data["pid"]),
            start_time_ns=int(data["start_time_ns"]),
            boot_id=str(data["boot_id"]),
            crash_id=str(data.get("crash_id") or uuid.uuid4().hex),
        )


@dataclass
class BlockFrame:
    """One decoded pipe frame or one frame waiting to be encoded."""

    sequence: int
    kind: str
    payload: bytes = b""
    identity: ProcessIdentity | None = None
    section: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    wire: bytes | None = None
    header: dict[str, Any] | None = None

    def header_dict(self) -> dict[str, Any]:
        if self.header is not None:
            return self.header
        header: dict[str, Any] = {
            "sequence": self.sequence,
            "kind": self.kind,
        }
        if self.identity is not None:
            header["identity"] = self.identity.as_dict()
        if self.section is not None:
            header["section"] = self.section
        if self.metadata:
            header["metadata"] = self.metadata
        return header

    def estimated_bytes(self) -> int:
        return len(self.payload) + len(self.wire or b"") + 256


@dataclass
class PipeReference:
    """Bounded accounting record for one pipe endpoint/session association."""

    ref_id: str
    read_fd: int
    session_id: str
    opened_at_ns: int
    bytes_read: int = 0
    frames_read: int = 0
    closed: bool = False

    def estimated_bytes(self) -> int:
        return 256 + len(self.ref_id) + len(self.session_id)

    def as_dict(self) -> dict[str, Any]:
        return {
            "ref_id": self.ref_id,
            "read_fd": self.read_fd,
            "session_id": self.session_id,
            "opened_at_ns": self.opened_at_ns,
            "bytes_read": self.bytes_read,
            "frames_read": self.frames_read,
            "closed": self.closed,
        }


@dataclass
class Waiter:
    """A bounded waiter for commit, recovery or backpressure completion."""

    waiter_id: str
    kind: str
    session_id: str | None
    created_at_ns: int
    deadline_ns: int
    event: threading.Event = field(default_factory=threading.Event, repr=False)
    payload: dict[str, Any] = field(default_factory=dict)

    def estimated_bytes(self) -> int:
        return 256 + len(self.waiter_id) + len(self.kind) + len(self.session_id or "")

    def wait(self, timeout_s: float) -> bool:
        return self.event.wait(timeout_s)


@dataclass
class FailureSample:
    """A bounded, structured record of one failed or isolated dump."""

    sample_id: str
    recorded_at_ns: int
    reason: str
    detail: str
    session_id: str
    dump_id: str
    pid: int | None = None
    process_instance_id: str | None = None
    collector_generation: int | None = None
    bytes_written: int = 0
    block_count: int = 0
    missing: list[str] = field(default_factory=list)
    source: str = "collector"

    def estimated_bytes(self) -> int:
        return len(json.dumps(self.as_dict(), ensure_ascii=False, sort_keys=True))

    def as_dict(self) -> dict[str, Any]:
        return {
            "sample_id": self.sample_id,
            "recorded_at_ns": self.recorded_at_ns,
            "reason": self.reason,
            "detail": self.detail,
            "session_id": self.session_id,
            "dump_id": self.dump_id,
            "pid": self.pid,
            "process_instance_id": self.process_instance_id,
            "collector_generation": self.collector_generation,
            "bytes_written": self.bytes_written,
            "block_count": self.block_count,
            "missing": list(self.missing),
            "source": self.source,
        }


@dataclass
class DumpManifest:
    """Authoritative complete-dump manifest written after validation."""

    schema: str
    dump_id: str
    status: str
    identity: dict[str, Any]
    collector_generation: int
    collector_id: str
    created_at_ns: int
    committed_at_ns: int
    block_count: int
    payload_bytes: int
    record_bytes: int
    records_sha256: str
    sections: dict[str, dict[str, Any]]
    segments: list[dict[str, Any]]
    commit_token: str
    commit_lock_holder: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "dump_id": self.dump_id,
            "status": self.status,
            "identity": self.identity,
            "collector_generation": self.collector_generation,
            "collector_id": self.collector_id,
            "created_at_ns": self.created_at_ns,
            "committed_at_ns": self.committed_at_ns,
            "block_count": self.block_count,
            "payload_bytes": self.payload_bytes,
            "record_bytes": self.record_bytes,
            "records_sha256": self.records_sha256,
            "sections": self.sections,
            "segments": self.segments,
            "commit_token": self.commit_token,
            "commit_lock_holder": self.commit_lock_holder,
        }


@dataclass
class CommitResult:
    ok: bool
    session_id: str
    dump_id: str
    status: str
    dump_path: str | None = None
    manifest_path: str | None = None
    quarantine_path: str | None = None
    failure_path: str | None = None
    manifest: dict[str, Any] | None = None
    reasons: list[str] = field(default_factory=list)
    commit_attempts: int = 0
