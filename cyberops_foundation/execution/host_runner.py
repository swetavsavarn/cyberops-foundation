"""Host-local runner: launches the trusted supervisor only (never tools directly)."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Optional


class HostLocalRunner:
    """
    Process launcher for Phase 4E-2B host execution.

    Tools are never invoked here. The runner only starts the supervisor module
    with shell=False, absolute interpreter path, and a minimal env.
    """

    runner_id = "host_local"

    def start_supervisor(
        self,
        *,
        python_abs: str,
        argv: list[str],
        env: dict[str, str],
        cwd: str | Path,
    ) -> subprocess.Popen:
        if not Path(python_abs).is_absolute():
            raise ValueError("python_abs must be absolute")
        if (
            len(argv) < 2
            or argv[0] != "-m"
            or not str(argv[1]).startswith("cyberops_foundation.execution.")
        ):
            raise ValueError(
                "host runner may only launch cyberops_foundation.execution.* modules"
            )
        cmd = [python_abs, *argv]
        return subprocess.Popen(
            cmd,
            shell=False,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            cwd=str(cwd),
        )

    @staticmethod
    def package_root_for_pythonpath() -> str:
        return str(Path(__file__).resolve().parents[2])

    @staticmethod
    def build_supervisor_env(
        *,
        pythonpath_root: Optional[str] = None,
        extra: Optional[dict[str, str]] = None,
    ) -> dict[str, str]:
        """
        Explicit minimal environment for the supervisor process.

        Does not inherit the parent process environment (avoids leaking secrets).
        """
        root = pythonpath_root or HostLocalRunner.package_root_for_pythonpath()
        env: dict[str, str] = {
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "LANG": "C",
            "LC_ALL": "C",
            "PYTHONPATH": root,
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        if extra:
            # Only allow known-safe overlays from caller (no arbitrary parent dump).
            for k, v in extra.items():
                if k in ("TZ", "TMPDIR") and isinstance(v, str) and v:
                    env[k] = v
        return env
