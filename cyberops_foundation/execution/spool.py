"""Durable execution spool with atomic JSON writes and path confinement."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path, PurePosixPath
from typing import Any, Optional

from ..schema import utc_now

# execution_id must be a single path segment (new_id("exec") style).
_EXECUTION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


class SpoolPathError(ValueError):
    """Spool path failed confinement checks — fail closed, do not delete."""


def expected_spool_path_rel(execution_id: str) -> str:
    if not _EXECUTION_ID_RE.fullmatch(str(execution_id or "")):
        raise SpoolPathError(f"invalid execution_id for spool path: {execution_id!r}")
    return f"spool/execution/{execution_id}"


def spool_dir(root: Path, execution_id: str) -> Path:
    return Path(root) / expected_spool_path_rel(execution_id)


def ensure_spool(root: Path, execution_id: str) -> Path:
    d = spool_dir(root, execution_id)
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    work = d / "work"
    work.mkdir(exist_ok=True)
    os.chmod(work, 0o700)
    return d


def resolve_confined_spool_dir(
    store_root: Path,
    execution_id: str,
    spool_path_rel: Optional[str] = None,
) -> Path:
    """
    Resolve the filesystem directory for an execution spool under hard confinement.

    Rules (fail closed):
    - execution_id must be a single safe path segment
    - spool_path_rel, if present, must exactly equal ``spool/execution/<execution_id>``
    - no absolute paths, ``..``, or unexpected components
    - realpath must remain strictly inside ``<root>/spool/execution/``
    - must not resolve to the spool root, store root, or a different execution dir
    """
    expected_rel = expected_spool_path_rel(execution_id)
    rel_raw = expected_rel if spool_path_rel is None else str(spool_path_rel)

    # Reject empty / NUL / absolute (POSIX or Windows-ish).
    if not rel_raw or "\x00" in rel_raw:
        raise SpoolPathError("empty or NUL spool_path_rel")
    if rel_raw.startswith(("/", "\\")) or (
        len(rel_raw) >= 2 and rel_raw[1] == ":" and rel_raw[0].isalpha()
    ):
        raise SpoolPathError(f"absolute spool_path_rel refused: {rel_raw!r}")

    try:
        rel = PurePosixPath(rel_raw.replace("\\", "/"))
    except Exception as exc:
        raise SpoolPathError(f"malformed spool_path_rel: {rel_raw!r}") from exc
    if rel.is_absolute() or rel.anchor:
        raise SpoolPathError(f"absolute spool_path_rel refused: {rel_raw!r}")
    if ".." in rel.parts:
        raise SpoolPathError(f"traversal in spool_path_rel refused: {rel_raw!r}")
    if any(part in ("", ".") for part in rel.parts):
        raise SpoolPathError(f"unexpected spool_path_rel components: {rel_raw!r}")
    if list(rel.parts) != ["spool", "execution", execution_id]:
        raise SpoolPathError(
            f"spool_path_rel must equal {expected_rel!r}, got {rel_raw!r}"
        )
    if str(rel) != expected_rel:
        raise SpoolPathError(
            f"spool_path_rel must equal {expected_rel!r}, got {rel_raw!r}"
        )

    root = Path(store_root).expanduser()
    try:
        root_real = Path(os.path.realpath(root))
    except OSError as exc:
        raise SpoolPathError(f"cannot realpath store root: {exc}") from exc

    spool_parent = root_real / "spool" / "execution"
    candidate = root_real / expected_rel

    # Resolve without following a final symlink escape: realpath the candidate.
    try:
        resolved = Path(os.path.realpath(candidate))
    except OSError as exc:
        raise SpoolPathError(f"cannot realpath spool candidate: {exc}") from exc

    # Canonical spool root (directory containing per-execution dirs).
    try:
        spool_parent.mkdir(parents=True, exist_ok=True)
        spool_parent_real = Path(os.path.realpath(spool_parent))
    except OSError as exc:
        raise SpoolPathError(f"cannot realpath spool parent: {exc}") from exc

    if resolved == spool_parent_real or resolved == root_real:
        raise SpoolPathError("refusing to target spool root or store root")
    if resolved.parent != spool_parent_real:
        raise SpoolPathError(
            f"spool realpath escapes confinement: {resolved} not under {spool_parent_real}"
        )
    if resolved.name != execution_id:
        raise SpoolPathError(
            f"spool directory name mismatch: {resolved.name!r} != {execution_id!r}"
        )
    return resolved


def atomic_write_json(path: Path, obj: Any) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    data = json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(str(tmp), str(path))
        os.chmod(path, 0o600)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def read_json(path: Path) -> dict[str, Any] | None:
    p = Path(path)
    if not p.is_file():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def stamp() -> str:
    return utc_now().isoformat()
