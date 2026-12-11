"""Safe generation-fenced coredump collector coordinator."""

from __future__ import annotations

import fcntl
import hashlib
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .bounded import BoundedMap, ByteBudget, RingBuffer
from .errors import (
    CapacityExceeded,
    CommitConflictError,
    CoreDumpError,
    IdentityMismatchError,
    IncompleteDumpError,
    LeaseFencedError,
    ProtocolError,
)
from .limits import DEFAULT_LIMITS, ResourceLimits
from .metrics import Metrics
from .models import (
    BlockFrame,
    BlockKind,
    CommitResult,
    DumpStatus,
    FailureSample,
    PipeReference,
    ProcessIdentity,
    SessionStatus,
    Waiter,
    new_id,
    now_ns,
)
from .protocol import (
    FrameDecoder,
    assert_sections_belong_to,
    build_core_blob,
    encode_frame,
    parse_core_blob,
    verify_compressed_segments,
)
from .storage import DumpStore, SessionRecord, StorageFaults


@dataclass
class BlockRecord:
    sequence: int
    kind: str
    section: str | None
    wire_bytes: int
    payload_bytes: int
    recorded_at_ns: int

    def estimated_bytes(self) -> int:
        return 192 + len(self.kind) + len(self.section or "")


class BlockLedger:
    """Fixed-cap metadata ring plus an active wire-byte budget."""

    def __init__(self, limits: ResourceLimits) -> None:
        self.limits = limits
        self.index = RingBuffer[BlockRecord](
            max_items=limits.max_dump_blocks,
            max_bytes=min(2 * 1024 * 1024, limits.max_dump_block_bytes),
            item_weight=BlockRecord.estimated_bytes,
            name="dump-block-index",
        )
        self.active_bytes = ByteBudget(limits.max_dump_block_bytes)
        self.active_count = 0
        self.peak_active_count = 0
        self.rejections = 0

    def reserve(self, wire_bytes: int) -> None:
        if self.active_count >= self.limits.max_dump_blocks:
            self.rejections += 1
            raise CapacityExceeded("active dump block count limit reached")
        try:
            self.active_bytes.reserve(wire_bytes)
        except CapacityExceeded:
            self.rejections += 1
            raise
        self.active_count += 1
        self.peak_active_count = max(self.peak_active_count, self.active_count)

    def release(self, wire_bytes: int) -> None:
        self.active_count = max(0, self.active_count - 1)
        self.active_bytes.release(wire_bytes)

    def record(self, record: BlockRecord) -> None:
        self.index.add(record)

    def snapshot(self) -> dict[str, Any]:
        return {
            "index": self.index.snapshot(),
            "active_bytes": self.active_bytes.snapshot(),
            "active_count": self.active_count,
            "peak_active_count": self.peak_active_count,
            "rejections": self.rejections,
        }


@dataclass
class RestartReport:
    generation_before: int
    generation_after: int
    collector_id_before: str
    collector_id_after: str
    recovery_ms: float
    quarantined_sessions: int
    recovered_orphans: int
    samples: list[FailureSample] = field(default_factory=list)
    within_deadline: bool = True

    def as_dict(self) -> dict[str, Any]:
        return {
            "generation_before": self.generation_before,
            "generation_after": self.generation_after,
            "collector_id_before": self.collector_id_before,
            "collector_id_after": self.collector_id_after,
            "recovery_ms": round(self.recovery_ms, 3),
            "deadline_ms": DEFAULT_LIMITS.recovery_deadline_ms,
            "within_deadline": self.within_deadline,
            "quarantined_sessions": self.quarantined_sessions,
            "recovered_orphans": self.recovered_orphans,
            "failure_samples": [sample.as_dict() for sample in self.samples],
        }


class DumpCoordinator:
    """In-process safe collector used by tests, labs and acceptance."""

    def __init__(
        self,
        root: str | Path,
        limits: ResourceLimits | None = None,
        faults: StorageFaults | None = None,
        *,
        acquire_process_lock: bool = True,
    ) -> None:
        self.root = Path(root)
        self.limits = limits or DEFAULT_LIMITS
        self.store = DumpStore(self.root, self.limits, faults)
        self.metrics = Metrics()
        self._process_lock_file: Any = None
        if acquire_process_lock:
            self._process_lock_file = open(self.store.collector_lock_path, "a+", encoding="utf-8")
            try:
                fcntl.flock(self._process_lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                self._process_lock_file.close()
                self._process_lock_file = None
                raise CoreDumpError("another DumpCoordinator owns this root") from exc
        state = self.store.read_state()
        self.generation = int(state.get("generation", 0)) + 1
        self.collector_id = f"collector-{os.getpid()}-{new_id('cid')[-8:]}"
        self.store.write_state(self.generation, self.collector_id)

        self.sessions = BoundedMap[SessionRecord](
            max_items=self.limits.max_session_records,
            max_bytes=self.limits.max_session_registry_bytes,
            value_weight=lambda session: 512 + len(session.session_id) + len(session.dump_id),
            name="sessions",
        )
        self.pipe_refs = BoundedMap[PipeReference](
            max_items=self.limits.max_pipe_references,
            max_bytes=self.limits.max_pipe_reference_bytes,
            value_weight=PipeReference.estimated_bytes,
            name="pipe-references",
        )
        self.wait_queue = BoundedMap[Waiter](
            max_items=self.limits.max_wait_queue_items,
            max_bytes=self.limits.max_wait_queue_bytes,
            value_weight=Waiter.estimated_bytes,
            name="wait-queue",
        )
        self.failure_samples = RingBuffer[FailureSample](
            max_items=self.limits.max_failed_samples,
            max_bytes=self.limits.max_failed_sample_bytes,
            item_weight=FailureSample.estimated_bytes,
            name="failed-samples",
        )
        self.blocks = BlockLedger(self.limits)

    def close(self) -> None:
        for session in list(self.sessions.values()):
            try:
                session.writer.close()
            except Exception:
                pass
        if self._process_lock_file is not None:
            try:
                fcntl.flock(self._process_lock_file.fileno(), fcntl.LOCK_UN)
            finally:
                self._process_lock_file.close()
                self._process_lock_file = None

    def open_session(self, identity: ProcessIdentity) -> SessionRecord:
        self.metrics.increment("sessions_opened")
        active_sessions = sum(
            1
            for session in self.sessions.values()
            if session.status in (SessionStatus.OPEN, SessionStatus.COMMITTING)
        )
        if active_sessions >= self.limits.max_active_sessions:
            self.metrics.increment("active_session_cap_rejections")
            raise CapacityExceeded(
                f"active session limit {self.limits.max_active_sessions} reached"
            )
        session = self.store.create_session(
            identity,
            generation=self.generation,
            collector_id=self.collector_id,
        )
        try:
            self.sessions.put(session.session_id, session)
        except CapacityExceeded:
            self.store.quarantine(
                session,
                reason=DumpStatus.DISK_FULL,
                detail="active session registry capacity exceeded",
            )
            raise
        return session

    def get_session(self, session_id: str) -> SessionRecord:
        return self.sessions.get(session_id)

    def register_pipe_ref(self, ref_id: str, read_fd: int, session_id: str) -> PipeReference:
        ref = PipeReference(
            ref_id=ref_id,
            read_fd=read_fd,
            session_id=session_id,
            opened_at_ns=now_ns(),
        )
        self.pipe_refs.put(ref_id, ref)
        self.metrics.increment("pipe_refs_registered")
        return ref

    def update_pipe_ref(
        self,
        ref_id: str,
        *,
        bytes_read: int = 0,
        frames_read: int = 0,
    ) -> None:
        if not self.pipe_refs.contains(ref_id):
            return
        ref = self.pipe_refs.get(ref_id)
        ref.bytes_read += bytes_read
        ref.frames_read += frames_read

    def unregister_pipe_ref(self, ref_id: str) -> PipeReference | None:
        if not self.pipe_refs.contains(ref_id):
            return None
        ref = self.pipe_refs.pop(ref_id)
        ref.closed = True
        self.metrics.increment("pipe_refs_closed")
        return ref

    def register_waiter(
        self,
        kind: str,
        session_id: str | None,
        timeout_ms: float | None = None,
    ) -> Waiter:
        timeout_s = (timeout_ms or 1_000.0) / 1000.0
        waiter = Waiter(
            waiter_id=new_id("wait"),
            kind=kind,
            session_id=session_id,
            created_at_ns=now_ns(),
            deadline_ns=now_ns() + int(timeout_s * 1_000_000_000),
        )
        self.wait_queue.put(waiter.waiter_id, waiter)
        self.metrics.increment("waiters_registered")
        return waiter

    def notify_session(self, session_id: str) -> int:
        notified = 0
        for waiter_id, waiter in list(self.wait_queue.items()):
            if waiter.session_id == session_id:
                waiter.event.set()
                self.wait_queue.pop(waiter_id)
                notified += 1
        if notified:
            self.metrics.increment("waiters_notified", notified)
        return notified

    def begin_session_frame(self, session: SessionRecord) -> BlockFrame:
        frame = BlockFrame(
            sequence=0,
            kind="session_begin",
            identity=session.identity,
            metadata={"collector_generation": session.generation},
        )
        self.accept_frame(session, frame, count_block=False)
        return frame

    def end_session_frame(self, session: SessionRecord) -> BlockFrame:
        frame = BlockFrame(
            sequence=1_000_000_000 + session.block_frames,
            kind="session_end",
            identity=session.identity,
        )
        self.accept_frame(session, frame, count_block=False)
        return frame

    def accept_frame(
        self,
        session: SessionRecord,
        frame: BlockFrame,
        *,
        count_block: bool = True,
    ) -> bytes:
        if frame.identity is not None and not session.identity.matches(frame.identity):
            self.metrics.increment("identity_rejections")
            raise IdentityMismatchError(
                f"frame {frame.sequence} pid={frame.identity.pid} instance="
                f"{frame.identity.process_instance_id} does not match session "
                f"pid={session.identity.pid} instance={session.identity.process_instance_id}"
            )
        if frame.wire is None:
            encode_frame(frame, max_header_bytes=self.limits.max_frame_header_bytes)
        assert frame.wire is not None
        if len(frame.payload) > self.limits.max_block_payload_bytes:
            raise CapacityExceeded(
                f"block payload {len(frame.payload)} exceeds "
                f"{self.limits.max_block_payload_bytes}"
            )
        self.blocks.reserve(len(frame.wire))
        try:
            with session.lock:
                if session.status != SessionStatus.OPEN:
                    raise LeaseFencedError(
                        f"session {session.session_id} is {session.status.value}"
                    )
                try:
                    self.store.append_wire(session, frame.wire)
                except Exception:
                    self.metrics.increment("write_failures")
                    raise
                if count_block and frame.kind in (
                    "section",
                    "compressed_segment",
                ):
                    session.block_frames += 1
                    session.payload_bytes += len(frame.payload)
                    self.metrics.increment("blocks_accepted")
                self.metrics.increment("frames_accepted")
                self.blocks.record(
                    BlockRecord(
                        sequence=frame.sequence,
                        kind=frame.kind,
                        section=frame.section,
                        wire_bytes=len(frame.wire),
                        payload_bytes=len(frame.payload),
                        recorded_at_ns=now_ns(),
                    )
                )
                return frame.wire
        finally:
            self.blocks.release(len(frame.wire))

    def add_failure_sample(self, sample: FailureSample) -> None:
        self.failure_samples.add(sample)
        self.metrics.increment("failed_samples_recorded")

    def quarantine_session(
        self,
        session: SessionRecord,
        *,
        reason: DumpStatus | str,
        detail: str,
        missing: list[str] | None = None,
    ) -> FailureSample:
        with session.lock:
            sample = self.store.quarantine(
                session,
                reason=reason,
                detail=detail,
                missing=missing,
            )
        self.add_failure_sample(sample)
        self.notify_session(session.session_id)
        self.metrics.increment("dumps_quarantined")
        return sample

    def restart(self, *, reason: str = "collector-restart") -> RestartReport:
        started = time.perf_counter()
        old_generation = self.generation
        old_collector_id = self.collector_id
        samples: list[FailureSample] = []
        quarantined_sessions = 0
        for session in list(self.sessions.values()):
            if session.status in (SessionStatus.OPEN, SessionStatus.COMMITTING):
                sample = self.store.quarantine(
                    session,
                    reason=DumpStatus.INTERRUPTED,
                    detail=(
                        f"{reason}: generation {old_generation} writer closed before commit; "
                        "old partial dump is isolated and never appended to a new generation"
                    ),
                    missing=["session_end", "commit_manifest"],
                )
                samples.append(sample)
                self.failure_samples.add(sample)
                quarantined_sessions += 1
            else:
                session.writer.close()
        for key in list(self.sessions.keys()):
            self.sessions.pop(key)
        for key in list(self.pipe_refs.keys()):
            ref = self.pipe_refs.pop(key)
            ref.closed = True
        recovered = self.store.recover_spool(self.generation + 1)
        for sample in recovered:
            samples.append(sample)
            self.failure_samples.add(sample)

        self.generation += 1
        self.collector_id = f"collector-{os.getpid()}-{new_id('cid')[-8:]}"
        self.store.write_state(self.generation, self.collector_id)
        recovery_ms = (time.perf_counter() - started) * 1000.0
        self.metrics.increment("collector_restarts")
        self.metrics.record_latency_ns("recovery_ms", int(recovery_ms * 1_000_000))
        report = RestartReport(
            generation_before=old_generation,
            generation_after=self.generation,
            collector_id_before=old_collector_id,
            collector_id_after=self.collector_id,
            recovery_ms=recovery_ms,
            quarantined_sessions=quarantined_sessions,
            recovered_orphans=len(recovered),
            samples=samples,
            within_deadline=recovery_ms <= self.limits.recovery_deadline_ms,
        )
        self.metrics.increment("recovery_within_deadline", 1 if report.within_deadline else 0)
        return report

    def _read_stored_frames(self, session: SessionRecord) -> list[BlockFrame]:
        decoder = FrameDecoder(max_payload_bytes=self.limits.max_block_payload_bytes)
        frames: list[BlockFrame] = []
        with open(session.data_path, "rb") as stream:
            while True:
                chunk = stream.read(1024 * 1024)
                if not chunk:
                    break
                frames.extend(decoder.feed(chunk))
        decoder.eof()
        return frames

    def _build_manifest(self, session: SessionRecord) -> dict[str, Any]:
        frames = self._read_stored_frames(session)
        if not frames:
            raise IncompleteDumpError("session contains no frames")
        kinds = {frame.kind for frame in frames}
        if BlockKind.SESSION_END.value not in kinds:
            raise IncompleteDumpError("missing session_end marker; stream did not finish cleanly")
        for frame in frames:
            if frame.identity is not None and not session.identity.matches(frame.identity):
                raise IdentityMismatchError(
                    "stored frame identity differs from session identity during commit"
                )

        section_stats: dict[str, dict[str, Any]] = {}
        segment_metadata: list[dict[str, Any]] = []
        compressed_records: list[dict[str, Any]] = []
        raw_sections: list[BlockFrame] = []
        for frame in frames:
            if frame.kind == "compressed_segment":
                metadata = dict(frame.metadata or {})
                compressed_records.append(
                    {
                        "index": int(metadata.get("index", len(compressed_records))),
                        "compressed": frame.payload,
                        "compressed_len": len(frame.payload),
                        "uncompressed_len": int(metadata.get("uncompressed_len", -1)),
                        "crc32": metadata.get("crc32"),
                        "sha256": metadata.get("sha256"),
                        "final": bool(metadata.get("final", False)),
                        "segment_count": int(metadata.get("segment_count", 0)),
                    }
                )
                segment_metadata.append(
                    {
                        key: value
                        for key, value in compressed_records[-1].items()
                        if key != "compressed"
                    }
                )
            elif frame.kind == "section":
                raw_sections.append(frame)

        if compressed_records:
            declared_count = int(compressed_records[-1].get("segment_count") or 0)
            if declared_count and len(compressed_records) != declared_count:
                raise IncompleteDumpError(
                    f"compressed segment count {len(compressed_records)} != declared {declared_count}"
                )
            if not any(record.get("final") for record in compressed_records):
                raise IncompleteDumpError("compressed stream has no final segment marker")
            expected_sha = None
            end_metadata = frames[-1].metadata if frames else {}
            # The blob digest is carried by the session begin/segment metadata.
            for frame in frames:
                if frame.kind == "compressed_segment" and frame.metadata.get("blob_sha256"):
                    expected_sha = str(frame.metadata["blob_sha256"])
                    break
            blob = verify_compressed_segments(
                compressed_records,
                expected_blob_sha256=expected_sha,
                expected_count=declared_count or None,
                max_segment_bytes=self.limits.max_compressed_segment_bytes,
            )
            sections = parse_core_blob(blob)
            by_kind = assert_sections_belong_to(
                sections,
                session.identity.as_dict(),
                required=("header", "stack", "memory_map", "threads"),
            )
            for kind, payload in by_kind.items():
                body = __import__("json").dumps(
                    payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
                ).encode("utf-8")
                section_stats[kind] = {
                    "blocks": 1,
                    "bytes": len(body),
                    "sha256": __import__("hashlib").sha256(body).hexdigest(),
                    "encoding": "core-tlv-json",
                }
        else:
            if not raw_sections:
                raise IncompleteDumpError("no section or compressed segment frames")
            assembled: dict[str, bytearray] = {}
            chunk_counts: dict[str, int] = {}
            encodings: dict[str, str] = {}
            for frame in raw_sections:
                kind = str(frame.section or frame.metadata.get("section") or "unknown")
                chunk_index = frame.metadata.get("chunk_index")
                chunk_count = frame.metadata.get("chunk_count")
                encodings[kind] = str(frame.metadata.get("encoding") or "json")
                if chunk_index is not None and chunk_count is not None:
                    chunk_counts[kind] = int(chunk_count)
                    assembled.setdefault(kind, bytearray())
                    assembled[kind].extend(frame.payload)
                elif kind in assembled:
                    assembled[kind].extend(frame.payload)
                else:
                    assembled[kind] = bytearray(frame.payload)
            if any(len(body) > self.limits.max_section_bytes for body in assembled.values()):
                raise CapacityExceeded("section reassembly exceeds max_section_bytes")
            core_sections = []
            for kind, body in assembled.items():
                if encodings.get(kind) == "binary":
                    section_stats[kind] = {
                        "blocks": sum(
                            1
                            for frame in raw_sections
                            if (frame.section or frame.metadata.get("section")) == kind
                        ),
                        "bytes": len(body),
                        "sha256": hashlib.sha256(bytes(body)).hexdigest(),
                        "encoding": "binary-block",
                    }
                    continue
                try:
                    payload = __import__("json").loads(bytes(body).decode("utf-8"))
                except (UnicodeDecodeError, __import__("json").JSONDecodeError) as exc:
                    raise ProtocolError(f"section {kind} is not valid JSON: {exc}") from exc
                core_sections.append(type("CoreSection", (), {"kind": kind, "payload": payload})())
            by_kind = assert_sections_belong_to(
                core_sections,
                session.identity.as_dict(),
                required=("header", "stack", "memory_map", "threads"),
            )
            for kind, payload in by_kind.items():
                body = bytes(assembled[kind])
                section_stats[kind] = {
                    "blocks": sum(
                        1 for frame in raw_sections if (frame.section or frame.metadata.get("section")) == kind
                    ),
                    "bytes": len(body),
                    "sha256": hashlib.sha256(body).hexdigest(),
                    "encoding": "json-block",
                }

        missing = [
            kind
            for kind in ("header", "stack", "memory_map", "threads")
            if kind not in section_stats
        ]
        if missing:
            raise IncompleteDumpError(f"missing required sections: {missing}")

        manifest = {
            "schema": "coredump-pipe-manifest/v1",
            "dump_id": session.dump_id,
            "status": "complete",
            "identity": session.identity.as_dict(),
            "collector_generation": session.generation,
            "collector_id": session.collector_id,
            "created_at_ns": session.created_at_ns,
            "committed_at_ns": now_ns(),
            "block_count": session.block_frames,
            "payload_bytes": session.payload_bytes,
            "record_bytes": session.wire_bytes,
            "records_sha256": hashlib.sha256(
                b"".join(frame.wire or b"" for frame in frames)
            ).hexdigest(),
            "sections": section_stats,
            "segments": segment_metadata,
            "commit_token": session.commit_token,
            "commit_lock_holder": self.collector_id,
        }
        return manifest

    def commit_session(
        self,
        session_id: str,
        *,
        commit_token: str | None = None,
        wait_timeout_ms: float = 2_000.0,
    ) -> CommitResult:
        session = self.sessions.get(session_id)
        if session is None:
            raise CommitConflictError(f"unknown session {session_id}")

        should_wait = False
        waiter: Waiter | None = None
        with session.lock:
            if commit_token is not None and commit_token != session.commit_token:
                raise CommitConflictError(f"commit token mismatch for {session_id}")
            if session.status == SessionStatus.COMPLETE and session.last_result is not None:
                return session.last_result
            if session.status == SessionStatus.QUARANTINED and session.last_result is not None:
                return session.last_result
            if session.status == SessionStatus.COMMITTING:
                waiter = self.register_waiter("commit", session_id, wait_timeout_ms)
                should_wait = True
            elif session.status == SessionStatus.OPEN:
                session.status = SessionStatus.COMMITTING
                session.commit_attempts += 1
            else:
                raise CommitConflictError(f"session {session_id} is {session.status.value}")

        if should_wait and waiter is not None:
            if not waiter.wait(wait_timeout_ms / 1000.0):
                self.wait_queue.pop(waiter.waiter_id) if self.wait_queue.contains(
                    waiter.waiter_id
                ) else None
                raise CommitConflictError(f"timed out waiting for commit of {session_id}")
            if session.last_result is not None:
                return session.last_result
            raise CommitConflictError(f"commit waiter woke without result for {session_id}")

        assert session.status == SessionStatus.COMMITTING
        try:
            manifest = self._build_manifest(session)
            data_path, manifest_path = self.store.publish_complete(session, manifest)
            result = CommitResult(
                ok=True,
                session_id=session.session_id,
                dump_id=session.dump_id,
                status=SessionStatus.COMPLETE.value,
                dump_path=str(data_path),
                manifest_path=str(manifest_path),
                manifest=manifest,
                commit_attempts=session.commit_attempts,
            )
            with session.lock:
                session.last_result = result
            self.notify_session(session.session_id)
            self.metrics.increment("dumps_committed")
            self.metrics.record_latency_ns("commit_ms", (now_ns() - manifest["committed_at_ns"]))
            return result
        except Exception as exc:
            reason = (
                DumpStatus.IDENTITY_MISMATCH.value
                if isinstance(exc, IdentityMismatchError)
                else DumpStatus.CORRUPT.value
                if isinstance(exc, ProtocolError)
                else DumpStatus.INCOMPLETE.value
            )
            missing: list[str] = []
            detail = str(exc)
            if isinstance(exc, IncompleteDumpError):
                detail = str(exc)
            sample = self.quarantine_session(
                session,
                reason=reason,
                detail=detail,
                missing=missing,
            )
            result = CommitResult(
                ok=False,
                session_id=session.session_id,
                dump_id=session.dump_id,
                status=DumpStatus.INCOMPLETE.value,
                quarantine_path=str(session.quarantine_path or ""),
                failure_path=str(session.failure_path or ""),
                reasons=[detail, sample.reason],
                commit_attempts=session.commit_attempts,
            )
            with session.lock:
                session.last_result = result
            self.notify_session(session.session_id)
            return result

    def resource_snapshot(self) -> dict[str, Any]:
        return {
            "limits": self.limits.as_dict(),
            "generation": self.generation,
            "collector_id": self.collector_id,
            "sessions": self.sessions.snapshot(),
            "dump_blocks": self.blocks.snapshot(),
            "pipe_references": self.pipe_refs.snapshot(),
            "wait_queue": self.wait_queue.snapshot(),
            "failed_samples": self.failure_samples.snapshot(),
            "metrics": self.metrics.snapshot(),
        }

    def failure_records(self) -> list[FailureSample]:
        return self.failure_samples.list()
