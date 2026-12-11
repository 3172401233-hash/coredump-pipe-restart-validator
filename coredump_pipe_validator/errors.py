"""Typed errors for the coredump pipe validator."""

from __future__ import annotations


class CoreDumpError(Exception):
    """Base class for all validator and reference collector errors."""

    code = "core-dump-error"


class ProtocolError(CoreDumpError):
    """A pipe frame is truncated, malformed or fails its checksum."""

    code = "protocol-error"


class IdentityMismatchError(CoreDumpError):
    """A block belongs to a different process instance than its session."""

    code = "identity-mismatch"


class IncompleteDumpError(CoreDumpError):
    """A dump lacks required sections or valid complete compressed segments."""

    code = "incomplete-dump"


class CommitConflictError(CoreDumpError):
    """Two consumers attempted to commit the same session."""

    code = "commit-conflict"


class LeaseFencedError(CoreDumpError):
    """A writer lease is closed, stale or belongs to an old generation."""

    code = "lease-fenced"


class CapacityExceeded(CoreDumpError):
    """A bounded in-memory resource reached its count or byte limit."""

    code = "capacity-exceeded"


class PipeBackpressureTimeout(CoreDumpError):
    """A crash helper could not drain a pipe before its write deadline."""

    code = "pipe-backpressure-timeout"


class StorageError(CoreDumpError):
    """A local storage operation failed, including simulated ENOSPC."""

    code = "storage-error"


class DiskFullError(StorageError):
    """The destination rejected writes because the storage budget is full."""

    code = "disk-full"
