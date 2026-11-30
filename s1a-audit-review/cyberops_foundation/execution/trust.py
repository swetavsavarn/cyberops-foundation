"""Trusted owner-writable prefix policy (router and supervisor share this)."""

from __future__ import annotations

import os
from pathlib import Path


class TrustConfigError(ValueError):
    """Trusted path configuration is missing or overly broad — fail closed."""


_BROAD_TWO_COMPONENT = frozenset(
    {
        ("private", "var"),
        ("private", "tmp"),
        ("usr", "bin"),
        ("usr", "sbin"),
    }
)


def _realpath_prefix(path: Path) -> Path:
    """
    Resolve symlinks consistently.

    If the path exists, use os.path.realpath. Otherwise resolve the longest
    existing ancestor and append the remaining components.
    """
    path = path.expanduser()
    if path.exists():
        return Path(os.path.realpath(path))
    cur = path
    missing: list[str] = []
    while not cur.exists() and cur != cur.parent:
        missing.append(cur.name)
        cur = cur.parent
    if cur.exists():
        resolved = Path(os.path.realpath(cur))
        for name in reversed(missing):
            resolved = resolved / name
        return resolved
    return Path(os.path.abspath(str(path)))


def normalize_trusted_prefix(prefix: str) -> str:
    raw = str(prefix or "").strip()
    if not raw:
        raise TrustConfigError("trusted owner-writable prefix must be non-empty")
    p = Path(raw).expanduser()
    if not p.is_absolute():
        raise TrustConfigError(f"trusted prefix must be absolute: {prefix}")
    if ".." in p.parts:
        raise TrustConfigError(f"trusted prefix must not contain '..': {prefix}")
    resolved = _realpath_prefix(p)
    s = str(resolved)
    if not s.endswith("/"):
        s = s + "/"
    return s


def validate_trusted_owner_writable_prefixes(prefixes: list[str] | None) -> list[str]:
    """
    Fail closed: require a non-empty list of non-broad absolute, realpath-canonical prefixes.

    A prefix is overly broad if it is `/` or has fewer than two non-root path
    components after symlink resolution (e.g. `/Users/`, `/opt/`). `/opt/homebrew/` is OK.
    """
    if not prefixes:
        raise TrustConfigError(
            "trusted_owner_writable_prefixes is required and must be non-empty"
        )
    out: list[str] = []
    seen: set[str] = set()
    for raw in prefixes:
        s = normalize_trusted_prefix(raw)
        if s == "/":
            raise TrustConfigError("refusing root '/' as trusted owner-writable prefix")
        parts = [p for p in Path(s).parts if p != "/"]
        if len(parts) < 2:
            raise TrustConfigError(
                f"trusted prefix too broad (need >=2 path components): {s}"
            )
        if tuple(parts[:2]) in _BROAD_TWO_COMPONENT and len(parts) == 2:
            raise TrustConfigError(f"trusted prefix too broad: {s}")
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def realpath_is_trusted(realpath: str, trusted_prefixes: list[str]) -> bool:
    """True if realpath is under one of the canonical trusted directory prefixes."""
    real = str(Path(os.path.realpath(realpath)))
    for pref in trusted_prefixes:
        if real == pref.rstrip("/") or real.startswith(pref):
            return True
    return False
