"""Real pipe transport and per-crash reader service."""

from __future__ import annotations

import os
import select
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from .collector import DumpCoordinator
from .errors import PipeBackpressureTimeout, ProtocolError
from .models import BlockFrame, DumpStatus, ProcessIdentity
from .protocol import FrameDecoder, encode_frame


def write_frame_to_pipe(
    write_fd: int,
    frame: BlockFrame,
    *,
    timeout_ms: float = 1_000.0,
    max_header_bytes: int = 64 * 1024,
) -> int:
    """Write one framed record with a deadline and partial-write progress.

    The write end is switched to non-blocking mode.  If the pipe buffer is full
    and the deadline expires, the crash helper receives
    :class:`PipeBackpressureTimeout` instead of blocking all crash handling.
    """

    wire = encode_frame(frame, max_header_bytes=max_header_bytes)
    try:
        os.set_blocking(write_fd, False)
    except OSError:
        pass
    deadline = time.monotonic() + timeout_ms / 1000.0
    view = memoryview(wire)
    while view:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise PipeBackpressureTimeout(
                f"pipe write deadline exceeded after {len(wire) - len(view)}/{len(wire)} bytes"
            )
        _, writable, _ = select.select([], [write_fd], [], min(remaining, 0.05))
        if not writable:
            continue
        try:
            written = os.write(write_fd, view)
        except BlockingIOError:
            continue
        if written <= 0:
            raise OSError("pipe write returned zero bytes")
        view = view[written:]
    return len(wire)


@dataclass
class PipeSessionHandle:
    ref_id: str
    read_fd: int
    write_fd: int
    session_id: str
    thread: threading.Thread
    identity: ProcessIdentity
    result: Any = None
    error: str | None = None
    bytes_read: int = 0
    frames_read: int = 0


class PipeCollectorService:
    """Owns one reader thread per pipe; one slow crash cannot block others."""

    def __init__(self, coordinator: DumpCoordinator) -> None:
        self.coordinator = coordinator
        self.handles: dict[str, PipeSessionHandle] = {}
        self._lock = threading.RLock()
        self.results: dict[str, Any] = {}
        self.errors: dict[str, str] = {}

    def attach(
        self,
        ref_id: str,
        read_fd: int,
        write_fd: int,
        identity: ProcessIdentity,
        *,
        session: Any | None = None,
    ) -> PipeSessionHandle:
        session = session or self.coordinator.open_session(identity)
        self.coordinator.register_pipe_ref(ref_id, read_fd, session.session_id)
        decoder = FrameDecoder(
            max_payload_bytes=self.coordinator.limits.max_block_payload_bytes
        )
        handle = PipeSessionHandle(
            ref_id=ref_id,
            read_fd=read_fd,
            write_fd=write_fd,
            session_id=session.session_id,
            thread=threading.Thread(
                target=self._reader_loop,
                args=(ref_id, read_fd, session, decoder),
                name=f"cdp-pipe-reader-{ref_id}",
                daemon=True,
            ),
            identity=identity,
        )
        with self._lock:
            self.handles[ref_id] = handle
        handle.thread.start()
        return handle

    def _reader_loop(
        self,
        ref_id: str,
        read_fd: int,
        session: Any,
        decoder: FrameDecoder,
    ) -> None:
        handle = self.handles.get(ref_id)
        try:
            while True:
                try:
                    chunk = os.read(read_fd, 65536)
                except OSError as exc:
                    self.errors[ref_id] = f"read failed: {exc}"
                    break
                if not chunk:
                    break
                if handle is not None:
                    handle.bytes_read += len(chunk)
                self.coordinator.update_pipe_ref(ref_id, bytes_read=len(chunk))
                try:
                    frames = decoder.feed(chunk)
                except ProtocolError as exc:
                    self.errors[ref_id] = str(exc)
                    if session.status.value == "open":
                        sample = self.coordinator.quarantine_session(
                            session,
                            reason=DumpStatus.CORRUPT,
                            detail=f"pipe frame protocol error: {exc}",
                        )
                        self.errors[ref_id] = sample.detail
                    break
                for frame in frames:
                    if handle is not None:
                        handle.frames_read += 1
                    self.coordinator.update_pipe_ref(ref_id, frames_read=1)
                    try:
                        self.coordinator.accept_frame(session, frame)
                    except Exception as exc:  # noqa: BLE001 - isolate this pipe
                        self.errors[ref_id] = f"accept failed: {type(exc).__name__}: {exc}"
                        if session.status.value == "open":
                            reason = (
                                DumpStatus.DISK_FULL
                                if type(exc).__name__ == "DiskFullError"
                                else DumpStatus.IDENTITY_MISMATCH
                                if type(exc).__name__ == "IdentityMismatchError"
                                else DumpStatus.CORRUPT
                            )
                            self.coordinator.quarantine_session(
                                session,
                                reason=reason,
                                detail=f"pipe ingest failure: {exc}",
                            )
                        break
                    if frame.kind == "session_end":
                        result = self.coordinator.commit_session(session.session_id)
                        self.results[session.session_id] = result
                        if handle is not None:
                            handle.result = result
            else:  # pragma: no cover - while loop always breaks
                pass
            try:
                decoder.eof()
            except ProtocolError as exc:
                self.errors[ref_id] = str(exc)
                if session.status.value == "open":
                    self.coordinator.quarantine_session(
                        session,
                        reason=DumpStatus.CORRUPT,
                        detail=f"truncated pipe stream: {exc}",
                    )
            if session.status.value == "open":
                result = self.coordinator.commit_session(session.session_id)
                self.results[session.session_id] = result
                if handle is not None:
                    handle.result = result
        except Exception as exc:  # noqa: BLE001 - reader thread must survive other pipes
            self.errors[ref_id] = f"reader fatal: {type(exc).__name__}: {exc}"
        finally:
            self.coordinator.unregister_pipe_ref(ref_id)
            try:
                os.close(read_fd)
            except OSError:
                pass
            if handle is not None and handle.result is None and session.status.value != "complete":
                handle.error = self.errors.get(ref_id)

    def join(self, ref_id: str, timeout: float = 5.0) -> PipeSessionHandle | None:
        handle = self.handles.get(ref_id)
        if handle is not None:
            handle.thread.join(timeout=timeout)
        return handle

    def join_all(self, timeout: float = 5.0) -> None:
        for handle in list(self.handles.values()):
            handle.thread.join(timeout=timeout)

    def close_write(self, write_fd: int) -> None:
        try:
            os.close(write_fd)
        except OSError:
            pass
