"""Process instance identity resolution from Linux ``/proc``."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .models import ProcessIdentity, new_id


@dataclass(frozen=True)
class ProcIdentity:
    pid: int
    start_time_ns: int
    boot_id: str
    exists: bool
    state: str | None = None


def read_boot_id(proc_root: str | Path = "/proc") -> str:
    path = Path(proc_root) / "sys" / "kernel" / "random" / "boot_id"
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        # Container environments may hide boot_id.  A stable fallback still
        # distinguishes boot/container instances for validator labs.
        return os.uname().nodename or "unknown-boot"


def read_process_start_time_ns(pid: int, proc_root: str | Path = "/proc") -> int | None:
    stat_path = Path(proc_root) / str(pid) / "stat"
    try:
        raw = stat_path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError:
        return None

    # comm is parenthesized and may contain spaces or parentheses.  Locate
    # the final closing parenthesis before parsing the remaining fields.
    closing = raw.rfind(b")")
    if closing < 0 or closing + 2 >= len(raw):
        return None
    rest = raw[closing + 2 :].split()
    if len(rest) < 19:
        return None
    try:
        # After removing "(comm)", rest[0] is stat field 3 (state).
        # starttime is stat field 22, hence zero-based index 19.
        start_ticks = int(rest[19])
    except ValueError:
        return None
    try:
        ticks_per_second = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
    except (ValueError, OSError, KeyError):
        ticks_per_second = 100
    return int(start_ticks * 1_000_000_000 / ticks_per_second)


def resolve_proc_identity(
    pid: int,
    *,
    proc_root: str | Path = "/proc",
    crash_id: str | None = None,
) -> ProcIdentity:
    start = read_process_start_time_ns(pid, proc_root)
    boot_id = read_boot_id(proc_root)
    state = None
    try:
        stat_raw = (Path(proc_root) / str(pid) / "stat").read_text(encoding="utf-8", errors="replace")
        closing = stat_raw.rfind(")")
        if closing >= 0:
            state = stat_raw[closing + 2 :].split()[0]
    except OSError:
        state = None
    return ProcIdentity(
        pid=pid,
        start_time_ns=start if start is not None else -1,
        boot_id=boot_id,
        exists=start is not None,
        state=state,
    )


def make_identity(
    pid: int,
    *,
    start_time_ns: int | None = None,
    boot_id: str | None = None,
    crash_id: str | None = None,
    proc_root: str | Path = "/proc",
) -> ProcessIdentity:
    """Create an identity, resolving /proc when start time is omitted."""

    if start_time_ns is None or boot_id is None:
        proc = resolve_proc_identity(pid, proc_root=proc_root)
        if start_time_ns is None:
            start_time_ns = proc.start_time_ns
        if boot_id is None:
            boot_id = proc.boot_id
    if start_time_ns is None or start_time_ns < 0:
        # Synthetic/deterministic tests supply explicit values.  For a real
        # process whose stat is already gone, use a crash-unique unavailable
        # marker rather than collapsing all reused PIDs together.
        start_time_ns = -int.from_bytes(os.urandom(8), "little")
    return ProcessIdentity(
        pid=pid,
        start_time_ns=start_time_ns,
        boot_id=boot_id or "unknown-boot",
        crash_id=crash_id or new_id("crash").removeprefix("crash-"),
    )
