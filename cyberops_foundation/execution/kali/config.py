"""Hardened Kali SSH configuration (fail-closed)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_SHELL_META = re.compile(r"[`$;&|<>(){}\\'\"\n\r\t\0 ]")
_HOST_OK = re.compile(r"^[A-Za-z0-9._:\[\]%-]{1,253}$")


class KaliConfigError(ValueError):
    """Invalid Kali SSH configuration."""


@dataclass(frozen=True)
class KaliSshConfig:
    host: str
    user: str
    identity_file: str
    known_hosts_file: str
    port: int = 22
    ssh_executable: str = "/usr/bin/ssh"
    connect_timeout_seconds: int = 10
    allowed_remote_binaries: tuple[str, ...] = ("/usr/bin/nmap",)
    remote_work_base: str = "/tmp/cyberops-work"
    max_artifact_bytes: int = 100 * 1024 * 1024

    def validate(self) -> None:
        host = str(self.host or "").strip()
        if not host or host.startswith("-") or _SHELL_META.search(host):
            raise KaliConfigError(f"unsafe Kali host rejected: {self.host!r}")
        if not _HOST_OK.fullmatch(host):
            raise KaliConfigError(f"invalid Kali host: {self.host!r}")

        user = str(self.user or "")
        if not _USER_RE.fullmatch(user):
            raise KaliConfigError(f"invalid Kali user: {self.user!r}")

        port = int(self.port)
        if port < 1 or port > 65535:
            raise KaliConfigError(f"invalid Kali SSH port: {self.port}")

        timeout = int(self.connect_timeout_seconds)
        if timeout < 1 or timeout > 60:
            raise KaliConfigError("connect_timeout_seconds must be in 1..60")

        identity = Path(self.identity_file)
        if not identity.is_absolute():
            raise KaliConfigError("identity_file must be an absolute path")
        if not identity.is_file():
            raise KaliConfigError(f"identity_file missing: {identity}")
        self._assert_safe_file_perms(identity, "identity_file")

        known = Path(self.known_hosts_file)
        if not known.is_absolute():
            raise KaliConfigError("known_hosts_file must be an absolute path")
        if not known.is_file():
            raise KaliConfigError(f"known_hosts_file missing: {known}")
        self._assert_safe_file_perms(known, "known_hosts_file", allow_group_read=True)

        ssh = Path(self.ssh_executable)
        if not ssh.is_absolute():
            raise KaliConfigError("ssh_executable must be absolute")
        if not ssh.is_file():
            raise KaliConfigError(f"ssh_executable missing: {ssh}")

        if not self.allowed_remote_binaries:
            raise KaliConfigError("allowed_remote_binaries must be non-empty")
        for bin_path in self.allowed_remote_binaries:
            if not isinstance(bin_path, str) or not bin_path.startswith("/"):
                raise KaliConfigError(
                    f"remote binary must be absolute path: {bin_path!r}"
                )
            if ".." in bin_path or _SHELL_META.search(bin_path):
                raise KaliConfigError(f"unsafe remote binary path: {bin_path!r}")

        base = str(self.remote_work_base or "")
        if not base.startswith("/") or ".." in base or _SHELL_META.search(base):
            raise KaliConfigError(f"unsafe remote_work_base: {base!r}")
        # No trailing slash normalization issues — reject empty segments
        parts = [p for p in base.split("/") if p]
        if not parts:
            raise KaliConfigError("remote_work_base too short")

        if int(self.max_artifact_bytes) < 1:
            raise KaliConfigError("max_artifact_bytes must be >= 1")

    @staticmethod
    def _assert_safe_file_perms(
        path: Path, label: str, *, allow_group_read: bool = False
    ) -> None:
        try:
            mode = path.stat().st_mode
        except OSError as exc:
            raise KaliConfigError(f"{label} unreadable: {exc}") from exc
        # Reject world-writable; identity must not be group/world-readable.
        if mode & 0o002:
            raise KaliConfigError(f"{label} is world-writable: {path}")
        if not allow_group_read and (mode & 0o077):
            raise KaliConfigError(
                f"{label} must not be group/world accessible: {path}"
            )

    def base_ssh_argv(self) -> list[str]:
        """Deterministic hardened OpenSSH argv prefix (never disables host-key checks)."""
        self.validate()
        return [
            str(self.ssh_executable),
            "-p",
            str(int(self.port)),
            "-i",
            str(self.identity_file),
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            f"UserKnownHostsFile={self.known_hosts_file}",
            "-o",
            f"ConnectTimeout={int(self.connect_timeout_seconds)}",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
            "-o",
            "PasswordAuthentication=no",
            "-o",
            "KbdInteractiveAuthentication=no",
            f"{self.user}@{self.host}",
        ]
