"""ExecutionIntent and host ExecutionConfig (4E-2B / S1-A)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from ..scope_schema import TargetRef
from .redact import assert_no_secrets
from .trust import TrustConfigError, validate_trusted_owner_writable_prefixes

DEFAULT_SUPERVISOR_MODULE = "cyberops_foundation.execution.supervisor"


@dataclass
class CaptureLimits:
    stdout_max_bytes: int = 1_048_576
    stderr_max_bytes: int = 262_144
    require_full_stdout: bool = False
    require_full_stderr: bool = False


@dataclass
class EvidenceRequirements:
    capture_stdout: bool = True
    capture_stderr: bool = True
    store_evidence: bool = False
    artifact_globs: list[str] = field(default_factory=list)


@dataclass
class ExecutionIntent:
    engagement_id: str
    client_request_id: str
    tool_id: str
    policy_method: str
    target: TargetRef
    args: dict[str, Any]
    http_method: Optional[str] = None
    approval_id: Optional[str] = None
    timeout_seconds: int = 60
    runner_id: str = "host_local"
    env_profile_id: str = "default"
    capture: CaptureLimits = field(default_factory=CaptureLimits)
    evidence: EvidenceRequirements = field(default_factory=EvidenceRequirements)

    def validate_no_secrets(self) -> None:
        assert_no_secrets(self.args, "args")


@dataclass
class ExecutionConfig:
    """Host configuration — trusted paths verified at runtime, not invented blindly.

    Rate limits: owner scope ``max_concurrency`` and ``requests_per_second`` are
    enforced at reservation time. Intent arguments cannot override them.
    ``max_active_per_engagement`` is a hard ceiling (default 1).
    """

    python_executable: str
    tool_executables: dict[str, str]  # tool_id -> absolute path
    trusted_owner_writable_prefixes: list[str] = field(default_factory=list)
    trusted_python_paths: list[str] = field(default_factory=list)
    runner_id: str = "host_local"
    env_profile_id: str = "default"
    max_active_per_engagement: int = 1
    spool_ttl_days: int = 7
    # Test-only override for controlled IPC fixtures (must be absolute module path under package).
    supervisor_module: str = DEFAULT_SUPERVISOR_MODULE

    def __post_init__(self) -> None:
        py = str(Path(self.python_executable).expanduser())
        if not Path(py).is_absolute():
            raise ValueError("python_executable must be absolute")
        self.python_executable = py
        if not self.trusted_python_paths:
            self.trusted_python_paths = [py]
        for tid, path in list(self.tool_executables.items()):
            p = str(Path(path).expanduser())
            if not Path(p).is_absolute():
                raise ValueError(f"tool executable must be absolute: {tid}")
            self.tool_executables[tid] = p
        try:
            self.trusted_owner_writable_prefixes = (
                validate_trusted_owner_writable_prefixes(
                    list(self.trusted_owner_writable_prefixes)
                )
            )
        except TrustConfigError as exc:
            raise ValueError(str(exc)) from exc
        ceiling = int(self.max_active_per_engagement)
        if ceiling < 1 or ceiling > 32:
            raise ValueError("max_active_per_engagement must be in 1..32")
        self.max_active_per_engagement = ceiling
        ttl = int(self.spool_ttl_days)
        if ttl < 1:
            raise ValueError("spool_ttl_days must be >= 1")
        self.spool_ttl_days = ttl
        mod = str(self.supervisor_module or DEFAULT_SUPERVISOR_MODULE).strip()
        if not mod.startswith("cyberops_foundation.execution"):
            raise ValueError(
                "supervisor_module must be under cyberops_foundation.execution"
            )
        self.supervisor_module = mod
