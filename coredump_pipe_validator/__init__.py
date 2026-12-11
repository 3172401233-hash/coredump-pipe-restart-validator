"""Coredump pipe restart safety and acceptance validator.

The package contains a deterministic reference protocol/state machine, a real
local pipe and filesystem lab, a deliberately unsafe negative control, and
strict acceptance checks.  It uses only the Python standard library.
"""

from .errors import (
    CapacityExceeded,
    CommitConflictError,
    CoreDumpError,
    IdentityMismatchError,
    IncompleteDumpError,
    LeaseFencedError,
    PipeBackpressureTimeout,
    ProtocolError,
    StorageError,
)
from .limits import ResourceLimits, SLOThresholds
from .models import (
    BlockFrame,
    CommitResult,
    DumpManifest,
    ProcessIdentity,
    SessionStatus,
)

__version__ = "1.0.0"

__all__ = [
    "BlockFrame",
    "CommitResult",
    "CoreDumpError",
    "CapacityExceeded",
    "CommitConflictError",
    "DumpManifest",
    "IdentityMismatchError",
    "IncompleteDumpError",
    "LeaseFencedError",
    "PipeBackpressureTimeout",
    "ProcessIdentity",
    "ProtocolError",
    "ResourceLimits",
    "SessionStatus",
    "SLOThresholds",
    "StorageError",
    "__version__",
]
