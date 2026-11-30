"""Executable / interpreter / supervisor integrity checks (best-effort on macOS)."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .digest import sha256_hex
from .trust import realpath_is_trusted


class IntegrityError(RuntimeError):
    """Mandatory integrity verification failed — fail closed."""


@dataclass(frozen=True)
class FileIdentity:
    abs_path: str
    realpath: str
    content_sha256: str
    mode: int
    st_uid: int
    st_gid: int


def _is_group_or_world_writable(mode: int) -> bool:
    return bool(mode & (stat.S_IWGRP | stat.S_IWOTH))


def inspect_file(
    path: Path | str,
    *,
    require_executable: bool = False,
    allow_owner_writable: bool = False,
    trusted_owner_writable_prefixes: Optional[list[str]] = None,
) -> FileIdentity:
    p = Path(path).expanduser()
    if not p.is_absolute():
        raise IntegrityError(f"path must be absolute: {path}")
    if not p.exists():
        raise IntegrityError(f"path does not exist: {p}")
    real = Path(os.path.realpath(p))
    if not real.is_file():
        raise IntegrityError(f"not a regular file: {real}")
    st = real.stat()
    mode = st.st_mode
    if require_executable and not (mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)):
        raise IntegrityError(f"not executable: {real}")
    if _is_group_or_world_writable(mode):
        raise IntegrityError(f"group/world-writable refused: {real}")
    prefixes = list(trusted_owner_writable_prefixes or [])
    # Always require the resolved path to sit under a trusted prefix when prefixes
    # are supplied (symlink escape to outside trust fails closed).
    if prefixes and not realpath_is_trusted(str(real), prefixes):
        raise IntegrityError(
            f"executable realpath not under trusted prefix: {real}"
        )
    owner_writable = bool(mode & stat.S_IWUSR)
    if owner_writable:
        if not prefixes:
            raise IntegrityError(
                "owner-writable executable requires non-empty trusted_owner_writable_prefixes"
            )
        if not allow_owner_writable:
            raise IntegrityError(
                f"owner-writable executable refused (allow_owner_writable=False): {real}"
            )
    try:
        data = real.read_bytes()
    except OSError as exc:
        raise IntegrityError(f"cannot read for hash: {real}: {exc}") from exc
    return FileIdentity(
        abs_path=str(p),
        realpath=str(real),
        content_sha256=sha256_hex(data),
        mode=mode,
        st_uid=st.st_uid,
        st_gid=st.st_gid,
    )


def process_start_identity(pid: int) -> Optional[str]:
    """
    Prefer macOS libproc start time; return opaque identity string or None.

    PID alone is never sufficient for attach decisions.
    """
    try:
        return _libproc_start_identity(pid)
    except Exception:
        return None


def _libproc_start_identity(pid: int) -> Optional[str]:
    import ctypes
    import sys

    if sys.platform != "darwin":
        return None

    # Minimal proc_bsdinfo layout (subset) — pbi_start_tvsec / pbi_start_tvusec
    # See <sys/proc_info.h> PROC_PIDTBSDINFO
    class TimeVal(ctypes.Structure):
        _fields_ = [("tv_sec", ctypes.c_int64), ("tv_usec", ctypes.c_int32)]

    class ProcBsdInfo(ctypes.Structure):
        _fields_ = [
            ("pbi_flags", ctypes.c_uint32),
            ("pbi_status", ctypes.c_uint32),
            ("pbi_xstatus", ctypes.c_uint32),
            ("pbi_pid", ctypes.c_uint32),
            ("pbi_ppid", ctypes.c_uint32),
            ("pbi_uid", ctypes.c_uint32),
            ("pbi_gid", ctypes.c_uint32),
            ("pbi_ruid", ctypes.c_uint32),
            ("pbi_rgid", ctypes.c_uint32),
            ("pbi_svuid", ctypes.c_uint32),
            ("pbi_svgid", ctypes.c_uint32),
            ("rfu_1", ctypes.c_uint32),
            ("pbi_comm", ctypes.c_char * 16),
            ("pbi_name", ctypes.c_char * 32),
            ("pbi_nfiles", ctypes.c_uint32),
            ("pbi_pgid", ctypes.c_uint32),
            ("pbi_pjobc", ctypes.c_uint32),
            ("e_tdev", ctypes.c_uint32),
            ("e_tpgid", ctypes.c_uint32),
            ("pbi_nice", ctypes.c_int32),
            ("pbi_start_tvsec", ctypes.c_uint64),
            ("pbi_start_tvusec", ctypes.c_uint64),
        ]

    PROC_PIDTBSDINFO = 3
    lib = ctypes.CDLL("/usr/lib/libproc.dylib")
    proc_pidinfo = lib.proc_pidinfo
    proc_pidinfo.argtypes = [
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_uint64,
        ctypes.c_void_p,
        ctypes.c_int,
    ]
    proc_pidinfo.restype = ctypes.c_int

    info = ProcBsdInfo()
    sz = ctypes.sizeof(info)
    got = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, ctypes.byref(info), sz)
    if got <= 0:
        return None
    if int(info.pbi_pid) != int(pid):
        return None
    return f"libproc:{info.pbi_start_tvsec}.{info.pbi_start_tvusec}"


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
