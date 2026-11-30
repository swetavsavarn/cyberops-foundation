"""Allowlisted Kali SSH transport — shell=False, path-confined artifacts."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .config import KaliSshConfig

_EXEC_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_CAPTURE_LIMIT = 2 * 1024 * 1024  # local stdout/stderr bound


class KaliTransportError(RuntimeError):
    """Fail-closed transport / allowlist / confinement error."""


@dataclass
class KaliExecResult:
    ok: bool
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool
    xml_fetched: bool
    local_xml_path: Optional[str]
    remote_workdir: str
    status: str  # success | timeout | failed | cancelled | refused
    details: dict[str, Any] = field(default_factory=dict)


def validate_execution_id(execution_id: str) -> str:
    eid = str(execution_id or "")
    if not _EXEC_ID_RE.fullmatch(eid):
        raise KaliTransportError(f"invalid execution_id for Kali workdir: {execution_id!r}")
    return eid


class KaliSshTransport:
    def __init__(self, config: KaliSshConfig):
        config.validate()
        self.config = config

    def remote_workdir_for(self, execution_id: str) -> str:
        eid = validate_execution_id(execution_id)
        base = self.config.remote_work_base.rstrip("/")
        return f"{base}/{eid}"

    def pid_file_for(self, execution_id: str) -> str:
        return f"{self.remote_workdir_for(execution_id)}/cyberops.pid"

    def assert_remote_workdir_confined(self, remote_workdir: str) -> str:
        base = self.config.remote_work_base.rstrip("/")
        wd = str(remote_workdir).rstrip("/")
        if not wd.startswith(base + "/"):
            raise KaliTransportError("remote_workdir escapes remote_work_base")
        rest = wd[len(base) + 1 :]
        if "/" in rest or not rest or rest in (".", ".."):
            raise KaliTransportError(
                "remote_workdir must be a direct child of remote_work_base"
            )
        validate_execution_id(rest)
        return wd

    def build_remote_command(
        self,
        remote_argv: list[str],
        *,
        remote_workdir: str,
        pid_file: str,
    ) -> str:
        if not remote_argv or not isinstance(remote_argv, list):
            raise KaliTransportError("remote_argv required")
        if not all(isinstance(a, str) for a in remote_argv):
            raise KaliTransportError("remote_argv must be list[str]")
        binary = remote_argv[0]
        if binary not in self.config.allowed_remote_binaries:
            raise KaliTransportError(f"remote binary not allowlisted: {binary!r}")
        wd = self.assert_remote_workdir_confined(remote_workdir)
        # pid_file must live inside workdir
        if not pid_file.startswith(wd + "/"):
            raise KaliTransportError("pid_file must be inside remote_workdir")
        quoted = " ".join(shlex.quote(a) for a in remote_argv)
        # Create confined dir, record PID, cd, exec allowlisted binary.
        # Use POSIX sh only; every user-controlled token is shlex.quote'd.
        return (
            f"mkdir -p -- {shlex.quote(wd)} && "
            f"chmod 700 -- {shlex.quote(wd)} && "
            f"printf '%s\\n' \"$$\" > {shlex.quote(pid_file)} && "
            f"cd -- {shlex.quote(wd)} && "
            f"exec {quoted}"
        )

    def _ssh_run(
        self,
        remote_command: str,
        *,
        timeout_seconds: int,
        capture_stdout: bool = True,
    ) -> subprocess.CompletedProcess[bytes]:
        if "StrictHostKeyChecking=no" in remote_command:
            raise KaliTransportError("refusing remote command that disables host key checks")
        argv = [*self.config.base_ssh_argv(), "--", remote_command]
        # Defense: never allow host-key disable flags in argv
        joined = " ".join(argv)
        if "StrictHostKeyChecking=no" in joined or "accept-new" in joined.lower():
            raise KaliTransportError("refusing SSH argv that disables host key checks")
        try:
            return subprocess.run(
                argv,
                shell=False,
                capture_output=True,
                timeout=max(1, int(timeout_seconds)),
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError(str(exc)) from exc

    def run_allowlisted(
        self,
        execution_id: str,
        remote_argv: list[str],
        *,
        timeout_seconds: int,
        local_work_dir: Path,
        fetch_xml: bool = False,
    ) -> KaliExecResult:
        eid = validate_execution_id(execution_id)
        remote_workdir = self.remote_workdir_for(eid)
        pid_file = self.pid_file_for(eid)
        local_work = Path(local_work_dir)
        local_work.mkdir(parents=True, exist_ok=True)

        cmd = self.build_remote_command(
            remote_argv, remote_workdir=remote_workdir, pid_file=pid_file
        )
        timed_out = False
        cancelled = False
        stdout = ""
        stderr = ""
        exit_code = -1
        try:
            try:
                proc = self._ssh_run(cmd, timeout_seconds=timeout_seconds)
                exit_code = int(proc.returncode)
                stdout = (proc.stdout or b"")[:_CAPTURE_LIMIT].decode("utf-8", errors="replace")
                stderr = (proc.stderr or b"")[:_CAPTURE_LIMIT].decode("utf-8", errors="replace")
            except TimeoutError:
                timed_out = True
                self.cancel_remote(eid)
                cancelled = True
                return KaliExecResult(
                    ok=False,
                    exit_code=-1,
                    stdout=stdout,
                    stderr=stderr or "remote execution timed out",
                    timed_out=True,
                    xml_fetched=False,
                    local_xml_path=None,
                    remote_workdir=remote_workdir,
                    status="timeout",
                )

            xml_path: Optional[str] = None
            xml_fetched = False
            if fetch_xml and exit_code == 0:
                xml_path = str(self._fetch_nmap_xml(remote_workdir, local_work))
                xml_fetched = True

            status = "success" if exit_code == 0 else "failed"
            return KaliExecResult(
                ok=exit_code == 0,
                exit_code=exit_code,
                stdout=stdout,
                stderr=stderr,
                timed_out=False,
                xml_fetched=xml_fetched,
                local_xml_path=xml_path,
                remote_workdir=remote_workdir,
                status=status,
            )
        finally:
            # Always attempt cleanup of remote workdir (confinement-checked).
            try:
                self._cleanup_remote_workdir(remote_workdir)
            except Exception:
                pass

    def _fetch_nmap_xml(self, remote_workdir: str, local_work_dir: Path) -> Path:
        wd = self.assert_remote_workdir_confined(remote_workdir)
        remote_xml = f"{wd}/nmap.xml"
        # Stream via ssh cat; enforce max_artifact_bytes.
        argv = [*self.config.base_ssh_argv(), "--", f"cat -- {shlex.quote(remote_xml)}"]
        joined = " ".join(argv)
        if "StrictHostKeyChecking=no" in joined:
            raise KaliTransportError("refusing SSH argv that disables host key checks")

        local_work_real = Path(os.path.realpath(local_work_dir))
        dest = local_work_real / "nmap.xml"
        # Ensure dest stays under local_work_dir
        if dest.parent != local_work_real:
            raise KaliTransportError("local nmap.xml path escapes work dir")

        fd, tmp_name = tempfile.mkstemp(dir=str(local_work_real), prefix=".nmap-xml-")
        written = 0
        rc = -1
        stderr = b""
        proc: Optional[subprocess.Popen[bytes]] = None
        try:
            with os.fdopen(fd, "wb") as out:
                proc = subprocess.Popen(
                    argv,
                    shell=False,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                assert proc.stdout is not None
                assert proc.stderr is not None
                try:
                    while True:
                        chunk = proc.stdout.read(65536)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > int(self.config.max_artifact_bytes):
                            proc.kill()
                            raise KaliTransportError(
                                f"remote nmap.xml exceeds max_artifact_bytes "
                                f"({self.config.max_artifact_bytes})"
                            )
                        out.write(chunk)
                    stderr = proc.stderr.read() or b""
                    rc = proc.wait(timeout=60)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        try:
                            proc.wait(timeout=5)
                        except Exception:
                            pass
                    # Close pipes explicitly to avoid ResourceWarning
                    for pipe in (proc.stdout, proc.stderr):
                        if pipe is not None:
                            try:
                                pipe.close()
                            except OSError:
                                pass
            if rc != 0:
                raise KaliTransportError(
                    f"failed to fetch remote nmap.xml (exit={rc}): "
                    f"{stderr[:500]!r}"
                )
            if written == 0:
                raise KaliTransportError("remote nmap.xml empty or missing")
            os.replace(tmp_name, dest)
            os.chmod(dest, 0o600)
            # Final confinement check
            dest_real = Path(os.path.realpath(dest))
            if dest_real.parent != local_work_real:
                raise KaliTransportError("fetched nmap.xml escaped local work dir")
            return dest_real
        finally:
            if os.path.exists(tmp_name):
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass

    def _cleanup_remote_workdir(self, remote_workdir: str) -> None:
        wd = self.assert_remote_workdir_confined(remote_workdir)
        cmd = f"rm -rf -- {shlex.quote(wd)}"
        try:
            self._ssh_run(cmd, timeout_seconds=min(30, self.config.connect_timeout_seconds + 20))
        except TimeoutError:
            pass

    def cancel_remote(self, execution_id: str) -> dict[str, Any]:
        eid = validate_execution_id(execution_id)
        wd = self.remote_workdir_for(eid)
        pid_file = self.pid_file_for(eid)
        self.assert_remote_workdir_confined(wd)
        # TERM then KILL process group / PID recorded in pid_file.
        script = (
            f"if [ -f {shlex.quote(pid_file)} ]; then "
            f"pid=$(cat {shlex.quote(pid_file)} 2>/dev/null || true); "
            f"if [ -n \"$pid\" ]; then "
            f"kill -TERM \"$pid\" 2>/dev/null || true; "
            f"sleep 1; "
            f"kill -KILL \"$pid\" 2>/dev/null || true; "
            f"kill -TERM -\"$pid\" 2>/dev/null || true; "
            f"kill -KILL -\"$pid\" 2>/dev/null || true; "
            f"fi; fi; "
            f"rm -rf -- {shlex.quote(wd)}"
        )
        timed_out = False
        exit_code = -1
        stderr = ""
        try:
            proc = self._ssh_run(script, timeout_seconds=30)
            exit_code = int(proc.returncode)
            stderr = (proc.stderr or b"")[:4096].decode("utf-8", errors="replace")
        except TimeoutError:
            timed_out = True
        return {
            "execution_id": eid,
            "cancelled": True,
            "timed_out": timed_out,
            "exit_code": exit_code,
            "stderr": stderr,
            "remote_workdir": wd,
        }

    def health_check(self) -> dict[str, Any]:
        """Operator-only reachability check — never called from validate/build."""
        if "/usr/bin/nmap" not in self.config.allowed_remote_binaries:
            raise KaliTransportError("health_check requires /usr/bin/nmap allowlisted")
        cmd = f"{shlex.quote('/usr/bin/nmap')} --version"
        try:
            proc = self._ssh_run(cmd, timeout_seconds=self.config.connect_timeout_seconds + 5)
        except TimeoutError as exc:
            return {"ok": False, "error": f"timeout: {exc}"}
        out = (proc.stdout or b"")[:4096].decode("utf-8", errors="replace")
        return {
            "ok": proc.returncode == 0,
            "exit_code": proc.returncode,
            "stdout": out,
            "stderr": (proc.stderr or b"")[:2048].decode("utf-8", errors="replace"),
        }
