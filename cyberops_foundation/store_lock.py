"""OS-level exclusive ownership of a FoundationStore storage root.

Uses POSIX advisory ``fcntl.flock(LOCK_EX | LOCK_NB)`` on
``<root>/.foundation.lock``. The lock is held by the open file descriptor;
the OS releases it when the descriptor is closed or the process exits.
The lock file is never unlinked as a substitute for unlocking.

The lock fd is marked close-on-exec / non-inheritable explicitly so child
processes (``subprocess``, ``os.fork`` exec) do not inherit the flock fd.
Process crash still releases the lock when the kernel closes the fd.

Platform: macOS and Linux (fcntl). Windows is not supported — constructor
raises StoreOwnershipError. Advisory locks are not a mandatory kernel
fence against every filesystem accessor (e.g. a process that never
takes the lock can still touch files).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

from .scope_exceptions import StoreOwnershipError

LOCK_FILENAME = ".foundation.lock"

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None  # type: ignore[assignment]


def _mark_cloexec(fd: int) -> None:
    """Best-effort: prevent lock fd inheritance by child processes."""
    if hasattr(os, "set_inheritable"):
        try:
            os.set_inheritable(fd, False)
        except OSError:
            pass
    if fcntl is None:
        return
    getfd = getattr(fcntl, "F_GETFD", None)
    setfd = getattr(fcntl, "F_SETFD", None)
    cloexec = getattr(fcntl, "FD_CLOEXEC", None)
    if getfd is None or setfd is None or cloexec is None:
        return
    try:
        flags = fcntl.fcntl(fd, getfd)
        fcntl.fcntl(fd, setfd, flags | cloexec)
    except OSError:
        pass


def acquire_exclusive_root_lock(root: Path) -> int:
    """Create/open the lock file and take a non-blocking exclusive flock.

    Must run before SQLite or key-lifecycle mutation. Does not unlink on
    contention. Raises StoreOwnershipError if another owner holds the lock.
    """
    if fcntl is None or not hasattr(fcntl, "flock"):
        raise StoreOwnershipError(
            "FoundationStore exclusive root lock requires POSIX fcntl.flock "
            "(macOS/Linux); this platform is unsupported"
        )
    root.mkdir(parents=True, exist_ok=True)
    path = root / LOCK_FILENAME
    fd = os.open(str(path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        _mark_cloexec(fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        os.close(fd)
        raise StoreOwnershipError(
            f"storage root already owned by another live FoundationStore: {root}"
        ) from exc
    except OSError:
        os.close(fd)
        raise
    return fd


def release_exclusive_root_lock(fd: Optional[int]) -> None:
    """Drop the flock and close the fd. Does not delete the lock file."""
    if fd is None:
        return
    if fcntl is not None and hasattr(fcntl, "flock"):
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
    try:
        os.close(fd)
    except OSError:
        pass
