"""Filesystem layout, generation fencing and atomic dump commit/quarantine."""

from __future__ import annotations

import errno
import fcntl
import json
import os
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from .errors import CommitConflictError, DiskFullError, LeaseFencedError, StorageError
from .limits import ResourceLimits
from .models import (
    DumpStatus,
    FailureSample,
    ProcessIdentity,
    SessionStatus,
    new_id,
    now_ns,
)


class StorageFaults:
    """Deterministic disk-full and stall hooks for labs and tests."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.disk_full_after_bytes: dict[str, int] = {}
        self.bytes_written_by_session: dict[str, int] = {}
        self.stall_events: dict[str, threading.Event] = {}
        self.stall_timeouts: dict[str, int] = {}

    def inject_disk_full_after(self, session_id: str, bytes_before_failure: int) -> None:
        with self._lock:
            self.disk_full_after_bytes[session_id] = bytes_before_failure
            self.bytes_written_by_session.setdefault(session_id, 0)

    def stall_session(self, session_id: str, *, timeout_s: float = 5.0) -> threading.Event:
        event = threading.Event()
        event.clear()
        with self._lock:
            self.stall_events[session_id] = event
            self.stall_timeouts[session_id] = timeout_s
        return event

    def release_session(self, session_id: str) -> None:
        with self._lock:
            event = self.stall_events.get(session_id)
        if event is not None:
            event.set()

    def before_write(self, session_id: str, size: int) -> None:
        with self._lock:
            event = self.stall_events.get(session_id)
            timeout_s = self.stall_timeouts.get(session_id, 5.0)
            limit = self.disk_full_after_bytes.get(session_id)
            used = self.bytes_written_by_session.get(session_id, 0)
        if event is not None and not event.wait(timeout_s):
            raise StorageError(f"injected storage stall timed out for {session_id}")
        if limit is not None and used + size > limit:
            raise DiskFullError(
                f"simulated ENOSPC for {session_id}: used={used}, requested={size}, "
                f"limit={limit}"
            )
        with self._lock:
            self.bytes_written_by_session[session_id] = used + size


@dataclass
class ManagedWriter:
    """A single append-only file handle bound to one session lease."""

    path: Path
    fd: int
    session_id: str
    generation: int
    lease_token: str
    closed: bool = False
    _write_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def write_all(self, data: bytes, faults: StorageFaults | None = None) -> int:
        if self.closed:
            raise LeaseFencedError(f"writer {self.session_id} is closed")
        view = memoryview(data)
        written_total = 0
        with self._write_lock:
            while view:
                if faults is not None:
                    faults.before_write(self.session_id, len(view))
                try:
                    written = os.write(self.fd, view)
                except OSError as exc:
                    if exc.errno == errno.ENOSPC:
                        raise DiskFullError(f"ENOSPC writing {self.path}: {exc}") from exc
                    raise StorageError(f"write failed for {self.path}: {exc}") from exc
                if written <= 0:
                    raise StorageError(f"short write to {self.path}")
                view = view[written:]
                written_total += written
        return written_total

    def fsync(self) -> None:
        if not self.closed:
            os.fsync(self.fd)

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            os.close(self.fd)
        except OSError:
            pass


@dataclass
class SessionRecord:
    session_id: str
    dump_id: str
    identity: ProcessIdentity
    generation: int
    collector_id: str
    created_at_ns: int
    data_path: Path
    meta_path: Path
    writer: ManagedWriter
    commit_token: str
    status: SessionStatus = SessionStatus.OPEN
    lock: threading.RLock = field(default_factory=threading.RLock, repr=False)
    block_frames: int = 0
    payload_bytes: int = 0
    wire_bytes: int = 0
    record_sha256: Any = None
    commit_attempts: int = 0
    final_path: Path | None = None
    manifest_path: Path | None = None
    quarantine_path: Path | None = None
    failure_path: Path | None = None
    last_result: Any = None

    def as_meta(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "dump_id": self.dump_id,
            "identity": self.identity.as_dict(),
            "collector_generation": self.generation,
            "collector_id": self.collector_id,
            "created_at_ns": self.created_at_ns,
            "data_path": str(self.data_path),
            "meta_path": str(self.meta_path),
            "commit_token": self.commit_token,
            "status": self.status.value,
        }


class DumpStore:
    """Filesystem authority for spool, complete and quarantine directories."""

    def __init__(
        self,
        root: str | Path,
        limits: ResourceLimits | None = None,
        faults: StorageFaults | None = None,
    ) -> None:
        self.root = Path(root)
        self.limits = limits or ResourceLimits()
        self.faults = faults or StorageFaults()
        self.spool_dir = self.root / "spool"
        self.complete_dir = self.root / "complete"
        self.quarantine_dir = self.root / "quarantine"
        self.state_dir = self.root / "state"
        self.committed_meta_dir = self.state_dir / "committed"
        self.locks_dir = self.root / "locks"
        self.state_path = self.state_dir / "collector-state.json"
        self.collector_lock_path = self.locks_dir / "collector.lock"
        self.commit_lock_path = self.locks_dir / "commit.lock"
        for directory in (
            self.spool_dir,
            self.complete_dir,
            self.quarantine_dir,
            self.state_dir,
            self.committed_meta_dir,
            self.locks_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True)
        self._commit_thread_lock = threading.RLock()

    def fsync_directory(self, path: Path) -> None:
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        fd = os.open(path, flags)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def atomic_write_json(self, path: Path, payload: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.{os.getpid()}.{new_id('tmp')}")
        data = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            self.fsync_directory(path.parent)
        except BaseException:
            try:
                temporary.unlink()
            except OSError:
                pass
            raise

    def read_state(self) -> dict[str, Any]:
        try:
            return json.loads(self.state_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"generation": 0, "collector_id": None, "updated_at_ns": 0}
        except (json.JSONDecodeError, OSError) as exc:
            raise StorageError(f"cannot read collector state {self.state_path}: {exc}") from exc

    def write_state(self, generation: int, collector_id: str) -> dict[str, Any]:
        state = {
            "schema": "coredump-collector-state/v1",
            "generation": generation,
            "collector_id": collector_id,
            "updated_at_ns": now_ns(),
        }
        self.atomic_write_json(self.state_path, state)
        return state

    @contextmanager
    def collector_lock(self) -> Iterator[Any]:
        self.locks_dir.mkdir(parents=True, exist_ok=True)
        handle = open(self.collector_lock_path, "a+", encoding="utf-8")
        try:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise StorageError("another collector process already owns this spool root") from exc
            yield handle
        finally:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            finally:
                handle.close()

    @contextmanager
    def commit_lock(self, timeout_ms: float | None = None) -> Iterator[Any]:
        timeout_s = (timeout_ms or self.limits.commit_lock_timeout_ms) / 1000.0
        deadline = time.monotonic() + timeout_s
        handle = open(self.commit_lock_path, "a+", encoding="utf-8")
        acquired = False
        try:
            while True:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    acquired = True
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise CommitConflictError("timed out waiting for global commit lock")
                    time.sleep(0.01)
            with self._commit_thread_lock:
                yield handle
        finally:
            if acquired:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
            handle.close()

    def create_session(
        self,
        identity: ProcessIdentity,
        *,
        generation: int,
        collector_id: str,
        created_at_ns: int | None = None,
    ) -> SessionRecord:
        session_id = new_id("sess")
        dump_id = f"{identity.dump_slug}-g{generation}-{session_id[-8:]}"
        data_path = self.spool_dir / f"{dump_id}.partial"
        meta_path = self.spool_dir / f"{dump_id}.session.json"
        if data_path.exists() or meta_path.exists():
            raise StorageError(f"dump identity collision: {dump_id}")
        fd = os.open(data_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        writer = ManagedWriter(
            path=data_path,
            fd=fd,
            session_id=session_id,
            generation=generation,
            lease_token=new_id("lease"),
        )
        record = SessionRecord(
            session_id=session_id,
            dump_id=dump_id,
            identity=identity,
            generation=generation,
            collector_id=collector_id,
            created_at_ns=created_at_ns or now_ns(),
            data_path=data_path,
            meta_path=meta_path,
            writer=writer,
            commit_token=new_id("commit"),
            record_sha256=__import__("hashlib").sha256(),
        )
        self.atomic_write_json(meta_path, record.as_meta())
        return record

    def append_wire(self, session: SessionRecord, wire: bytes) -> int:
        if session.status != SessionStatus.OPEN:
            raise LeaseFencedError(
                f"session {session.session_id} is {session.status.value}; writes are fenced"
            )
        written = session.writer.write_all(wire, faults=self.faults)
        session.wire_bytes += written
        return written

    def write_manifest(self, session: SessionRecord, manifest: dict[str, Any]) -> Path:
        manifest_path = self.spool_dir / f"{session.dump_id}.manifest.json"
        self.atomic_write_json(manifest_path, manifest)
        session.manifest_path = manifest_path
        return manifest_path

    def publish_complete(self, session: SessionRecord, manifest: dict[str, Any]) -> tuple[Path, Path]:
        """Validate-independent publication step called after protocol checks."""

        if session.status not in (SessionStatus.COMMITTING, SessionStatus.OPEN):
            raise CommitConflictError(f"session {session.session_id} is not committable")
        manifest_path = self.write_manifest(session, manifest)
        session.writer.fsync()
        session.writer.close()
        with self.commit_lock():
            complete_data = self.complete_dir / f"{session.dump_id}.dump"
            complete_manifest = self.complete_dir / f"{session.dump_id}.manifest.json"
            if complete_data.exists() or complete_manifest.exists():
                raise CommitConflictError(f"complete destination already exists: {session.dump_id}")
            os.replace(session.data_path, complete_data)
            os.replace(manifest_path, complete_manifest)
            self.fsync_directory(self.complete_dir)
            committed_meta = self.committed_meta_dir / f"{session.dump_id}.session.json"
            try:
                os.replace(session.meta_path, committed_meta)
            except FileNotFoundError:
                pass
            self.fsync_directory(self.state_dir)
        session.final_path = complete_data
        session.manifest_path = complete_manifest
        session.status = SessionStatus.COMPLETE
        return complete_data, complete_manifest

    def quarantine(
        self,
        session: SessionRecord,
        *,
        reason: DumpStatus | str,
        detail: str,
        missing: list[str] | None = None,
        source: str = "collector",
    ) -> FailureSample:
        if session.status == SessionStatus.COMPLETE:
            raise CommitConflictError("cannot quarantine a committed dump")
        session.status = SessionStatus.QUARANTINED
        reason_value = reason.value if isinstance(reason, DumpStatus) else str(reason)
        try:
            session.writer.close()
        except Exception:
            pass
        q_data = self.quarantine_dir / f"{session.dump_id}.partial"
        q_meta = self.quarantine_dir / f"{session.dump_id}.session.json"
        q_failure = self.quarantine_dir / f"{session.dump_id}.failure.json"
        if session.data_path.exists():
            os.replace(session.data_path, q_data)
        if session.meta_path.exists():
            os.replace(session.meta_path, q_meta)
        sample = FailureSample(
            sample_id=new_id("failure"),
            recorded_at_ns=now_ns(),
            reason=reason_value,
            detail=detail,
            session_id=session.session_id,
            dump_id=session.dump_id,
            pid=session.identity.pid,
            process_instance_id=session.identity.process_instance_id,
            collector_generation=session.generation,
            bytes_written=session.wire_bytes,
            block_count=session.block_frames,
            missing=list(missing or []),
            source=source,
        )
        failure_payload = {
            "schema": "coredump-failure/v1",
            "status": DumpStatus.INCOMPLETE.value if reason_value not in {
                DumpStatus.DISK_FULL.value,
                DumpStatus.BACKPRESSURE_TIMEOUT.value,
                DumpStatus.IDENTITY_MISMATCH.value,
                DumpStatus.INTERRUPTED.value,
                DumpStatus.CORRUPT.value,
            } else reason_value,
            "complete": False,
            **sample.as_dict(),
        }
        self.atomic_write_json(q_failure, failure_payload)
        session.quarantine_path = q_data if q_data.exists() else None
        session.failure_path = q_failure
        return sample

    def quarantine_orphan(
        self,
        meta: dict[str, Any],
        *,
        reason: str,
        detail: str,
    ) -> FailureSample:
        dump_id = str(meta.get("dump_id") or new_id("orphan"))
        data_path = Path(meta.get("data_path") or self.spool_dir / f"{dump_id}.partial")
        meta_path = Path(meta.get("meta_path") or self.spool_dir / f"{dump_id}.session.json")
        q_data = self.quarantine_dir / f"{dump_id}.partial"
        q_meta = self.quarantine_dir / f"{dump_id}.session.json"
        q_failure = self.quarantine_dir / f"{dump_id}.failure.json"
        if data_path.exists():
            os.replace(data_path, q_data)
        if meta_path.exists():
            os.replace(meta_path, q_meta)
        identity = meta.get("identity") or {}
        sample = FailureSample(
            sample_id=new_id("failure"),
            recorded_at_ns=now_ns(),
            reason=reason,
            detail=detail,
            session_id=str(meta.get("session_id") or "orphan"),
            dump_id=dump_id,
            pid=identity.get("pid"),
            process_instance_id=identity.get("process_instance_id"),
            collector_generation=meta.get("collector_generation"),
            bytes_written=0,
            block_count=0,
            source="recovery",
        )
        self.atomic_write_json(
            q_failure,
            {"schema": "coredump-failure/v1", "status": reason, "complete": False, **sample.as_dict()},
        )
        return sample

    def recover_spool(self, current_generation: int) -> list[FailureSample]:
        """Isolate every orphaned spool session.

        Restart never appends old bytes to a new dump.  A session left by a
        previous collector generation is incomplete from the perspective of
        the new generation and is moved to quarantine with an explicit reason.
        """

        samples: list[FailureSample] = []
        for meta_path in sorted(self.spool_dir.glob("*.session.json")):
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError) as exc:
                orphan_meta = {"dump_id": meta_path.name.split(".session.json")[0]}
                samples.append(
                    self.quarantine_orphan(
                        orphan_meta,
                        reason=DumpStatus.CORRUPT.value,
                        detail=f"unreadable session metadata: {exc}",
                    )
                )
                continue
            generation = int(meta.get("collector_generation", 0))
            reason = (
                DumpStatus.INTERRUPTED.value
                if generation < current_generation
                else DumpStatus.INCOMPLETE.value
            )
            samples.append(
                self.quarantine_orphan(
                    meta,
                    reason=reason,
                    detail=(
                        f"collector generation {generation} did not commit before recovery "
                        f"generation {current_generation}"
                    ),
                )
            )
        for partial in sorted(self.spool_dir.glob("*.partial")):
            dump_id = partial.name[: -len(".partial")]
            samples.append(
                self.quarantine_orphan(
                    {"dump_id": dump_id, "data_path": str(partial)},
                    reason=DumpStatus.INCOMPLETE.value,
                    detail="partial data file has no session metadata",
                )
            )
        return samples

    def list_complete(self) -> list[Path]:
        return sorted(self.complete_dir.glob("*.manifest.json"))

    def list_quarantine_failures(self) -> list[Path]:
        return sorted(self.quarantine_dir.glob("*.failure.json"))
