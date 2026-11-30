"""
Supervisor process entry (Phase 4E-2B / S1-A).

Launched as:
  <trusted-python> -m cyberops_foundation.execution.supervisor --spool <dir> ...

IPC: stdin/stdout JSON Lines. stdout is protocol-only.
Cancellation: CANCEL message (run_token-bound) and/or spool cancel.request file.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Optional

from .digest import sha256_hex
from .integrity import inspect_file, process_start_identity
from .spool import atomic_write_json, stamp
from .trust import TrustConfigError, validate_trusted_owner_writable_prefixes


def _safe_child_pgid(pid: int) -> Optional[int]:
    """
    Return the child's process-group id only if it is safe to signal.

    Refuses pgid <= 1 and the supervisor's own process group (never signal parent).
    """
    if pid <= 0:
        return None
    try:
        pgid = int(os.getpgid(pid))
    except (ProcessLookupError, PermissionError, OSError):
        return None
    if pgid <= 1:
        return None
    try:
        self_pgid = int(os.getpgrp())
    except OSError:
        return None
    if pgid == self_pgid:
        return None
    return pgid


def _process_group_alive(pgid: int) -> bool:
    """True if at least one process remains in the group (signal 0 probe)."""
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        # Group exists but we cannot signal it — treat as still present.
        return True
    except OSError:
        return False


def _signal_process_group(pgid: int, sig: int) -> None:
    try:
        os.killpg(pgid, sig)
    except ProcessLookupError:
        return
    except PermissionError:
        return
    except OSError:
        return


def terminate_process_group(
    pgid: Optional[int],
    *,
    grace_seconds: float = 2.0,
    proc: Optional[subprocess.Popen] = None,
) -> bool:
    """
    SIGTERM the process group, wait a bounded grace period, then SIGKILL the
    group if any members remain — even when the direct child has already exited.

    Returns True if the group appears empty afterward (or pgid was unset and
    the direct child was killed best-effort).
    """
    if pgid is None:
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
            except Exception:
                pass
            try:
                proc.wait(timeout=2)
            except Exception:
                pass
        return True

    # Re-validate: never escalate against our own group.
    try:
        if pgid == int(os.getpgrp()) or pgid <= 1:
            return False
    except OSError:
        return False

    _signal_process_group(pgid, signal.SIGTERM)
    deadline = time.monotonic() + max(0.05, float(grace_seconds))
    while time.monotonic() < deadline:
        if not _process_group_alive(pgid):
            return True
        time.sleep(0.05)

    if _process_group_alive(pgid):
        _signal_process_group(pgid, signal.SIGKILL)
        kill_deadline = time.monotonic() + 2.0
        while time.monotonic() < kill_deadline:
            if not _process_group_alive(pgid):
                return True
            time.sleep(0.05)

    return not _process_group_alive(pgid)


def _emit(msg: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(msg, sort_keys=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _recv(timeout: float) -> Optional[dict[str, Any]]:
    import select

    r, _, _ = select.select([sys.stdin], [], [], timeout)
    if not r:
        return None
    line = sys.stdin.readline()
    if not line:
        return None
    return json.loads(line)


def _fail(spool: Path, execution_id: str, error: str, code: int) -> int:
    payload: dict[str, Any] = {
        "execution_id": execution_id,
        "ok": False,
        "error": error,
        "ended_at": stamp(),
    }
    if "cancelled" in error:
        payload["cancelled"] = True
        payload["exit_code"] = None
    atomic_write_json(spool / "result.json", payload)
    return code


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="cyberops-supervisor")
    parser.add_argument("--spool", required=True)
    parser.add_argument("--execution-id", required=True)
    parser.add_argument("--run-token", required=True)
    parser.add_argument("--expected-python-realpath", required=True)
    parser.add_argument("--expected-python-sha256", required=True)
    parser.add_argument("--expected-supervisor-sha256", required=True)
    parser.add_argument("--expected-exec-realpath", required=True)
    parser.add_argument("--expected-exec-sha256", required=True)
    parser.add_argument("--argv-json", required=True)
    parser.add_argument("--timeout-seconds", type=int, required=True)
    parser.add_argument("--stdout-max", type=int, default=1048576)
    parser.add_argument("--stderr-max", type=int, default=262144)
    parser.add_argument("--trusted-ow-prefix", action="append", default=[])
    parser.add_argument("--handshake-timeout", type=float, default=60.0)
    parser.add_argument("--expected-invocation-digest", default="")
    args = parser.parse_args(argv)

    spool = Path(args.spool)
    spool.mkdir(parents=True, exist_ok=True)
    work = spool / "work"
    work.mkdir(exist_ok=True)

    # Fail closed: empty/missing/broad trusted prefixes are refused.
    try:
        trusted_prefixes = validate_trusted_owner_writable_prefixes(
            list(args.trusted_ow_prefix)
        )
    except TrustConfigError as exc:
        return _fail(spool, args.execution_id, f"trust_config: {exc}", 2)

    # --- interpreter + supervisor integrity ---
    try:
        py_id = inspect_file(
            sys.executable,
            require_executable=True,
            allow_owner_writable=True,
            trusted_owner_writable_prefixes=trusted_prefixes,
        )
    except Exception as exc:
        return _fail(spool, args.execution_id, f"interpreter_integrity: {exc}", 2)

    if py_id.realpath != args.expected_python_realpath:
        return _fail(spool, args.execution_id, "python_realpath_mismatch", 2)
    if py_id.content_sha256 != args.expected_python_sha256:
        return _fail(spool, args.execution_id, "python_hash_mismatch", 2)

    mod_path = Path(__file__).resolve()
    try:
        sup_hash = sha256_hex(mod_path.read_bytes())
    except OSError as exc:
        return _fail(spool, args.execution_id, f"supervisor_hash_unreadable: {exc}", 2)
    if sup_hash != args.expected_supervisor_sha256:
        return _fail(spool, args.execution_id, "supervisor_hash_mismatch", 2)
    if mod_path.stat().st_mode & 0o022:
        return _fail(spool, args.execution_id, "supervisor_world_or_group_writable", 2)

    spid = os.getpid()
    start_id = process_start_identity(spid)
    atomic_write_json(
        spool / "supervisor.json",
        {
            "execution_id": args.execution_id,
            "pid": spid,
            "pgid": os.getpgrp(),
            "run_token": args.run_token,
            "process_start_identity": start_id,
            "started_at": stamp(),
            "python_realpath": py_id.realpath,
            "supervisor_path": str(mod_path),
            "supervisor_sha256": sup_hash,
        },
    )

    try:
        tool_id = inspect_file(
            args.expected_exec_realpath,
            require_executable=True,
            allow_owner_writable=True,
            trusted_owner_writable_prefixes=trusted_prefixes,
        )
    except Exception as exc:
        return _fail(spool, args.execution_id, f"tool_integrity: {exc}", 2)
    if tool_id.realpath != args.expected_exec_realpath:
        return _fail(spool, args.execution_id, "tool_realpath_mismatch", 2)
    if tool_id.content_sha256 != args.expected_exec_sha256:
        return _fail(spool, args.execution_id, "tool_hash_mismatch", 2)

    child_argv = json.loads(args.argv_json)
    if not isinstance(child_argv, list) or not child_argv:
        return _fail(spool, args.execution_id, "invalid_argv", 2)

    _emit(
        {
            "type": "READY",
            "execution_id": args.execution_id,
            "run_token": args.run_token,
            "executable_realpath": tool_id.realpath,
            "executable_content_sha256": tool_id.content_sha256,
            "argv": child_argv,
            "supervisor_pid": spid,
            "process_start_identity": start_id,
        }
    )

    msg = _recv(args.handshake_timeout)
    if not msg:
        return _fail(spool, args.execution_id, "handshake_timeout", 3)
    if not isinstance(msg, dict) or "type" not in msg:
        return _fail(spool, args.execution_id, "malformed_handshake", 3)
    if msg.get("type") == "READY":
        return _fail(spool, args.execution_id, "duplicate_or_unexpected_ready", 3)
    if msg.get("type") == "ABORT":
        atomic_write_json(
            spool / "result.json",
            {
                "execution_id": args.execution_id,
                "ok": False,
                "error": "aborted",
                "reason": msg.get("reason"),
                "ended_at": stamp(),
            },
        )
        return 4
    if msg.get("type") != "SPAWN_PERMIT":
        return _fail(
            spool, args.execution_id, f"unexpected_message:{msg.get('type')}", 3
        )
    if msg.get("run_token") != args.run_token:
        return _fail(spool, args.execution_id, "permit_token_mismatch", 3)
    expected_digest = (args.expected_invocation_digest or "").strip()
    if expected_digest:
        if msg.get("invocation_digest") != expected_digest:
            return _fail(spool, args.execution_id, "permit_invocation_digest_mismatch", 3)
    # Reject cancel-before-spawn if operator already requested cancel.
    cancel_marker = spool / "cancel.request"
    if cancel_marker.is_file():
        return _fail(spool, args.execution_id, "cancelled_before_spawn", 4)

    # Re-hash tool immediately before spawn (reduce TOCTOU; not eliminate — see docs)
    try:
        tool2 = inspect_file(
            args.expected_exec_realpath,
            require_executable=True,
            allow_owner_writable=True,
            trusted_owner_writable_prefixes=trusted_prefixes,
        )
    except Exception as exc:
        return _fail(spool, args.execution_id, f"pre_spawn_tool_integrity: {exc}", 2)
    if tool2.content_sha256 != args.expected_exec_sha256:
        return _fail(spool, args.execution_id, "pre_spawn_tool_hash_mismatch", 2)
    if tool2.realpath != args.expected_exec_realpath:
        return _fail(spool, args.execution_id, "pre_spawn_tool_realpath_mismatch", 2)

    # Defense in depth: argv[0] must be the verified tool realpath.
    if child_argv[0] != tool2.realpath:
        return _fail(spool, args.execution_id, "argv0_tool_realpath_mismatch", 2)

    stdout_path = spool / "stdout.part"
    stderr_path = spool / "stderr.part"
    timed_out = False
    cancelled = False
    exit_code: Optional[int] = None
    out_trunc = False
    err_trunc = False

    # Minimal child environment — never export run token or parent secrets.
    env = {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "LANG": "C",
        "LC_ALL": "C",
        "CYBEROPS_EXECUTION_ID": args.execution_id,
    }

    child_pgid: Optional[int] = None
    process_group_cleared: Optional[bool] = None
    try:
        with open(stdout_path, "wb") as out_f, open(stderr_path, "wb") as err_f:
            proc = subprocess.Popen(
                child_argv,
                shell=False,
                cwd=str(work),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
            child_pgid = _safe_child_pgid(proc.pid)
            child_start = process_start_identity(proc.pid)
            atomic_write_json(
                spool / "child.json",
                {
                    "execution_id": args.execution_id,
                    "pid": proc.pid,
                    "pgid": child_pgid,
                    "process_start_identity": child_start,
                    "executable_realpath": tool2.realpath,
                    "executable_content_sha256": tool2.content_sha256,
                    "started_at": stamp(),
                },
            )

            import threading

            cancel_box = {"hit": False}

            def _watch_cancel() -> None:
                # SIGTERM only; main thread always escalates SIGKILL to the
                # captured process group so descendants cannot outlive cancel.
                while not cancel_box["hit"]:
                    if cancel_marker.is_file():
                        cancel_box["hit"] = True
                        if child_pgid is not None:
                            _signal_process_group(child_pgid, signal.SIGTERM)
                        else:
                            try:
                                proc.terminate()
                            except Exception:
                                pass
                        return
                    m = _recv(0.25)
                    if not m:
                        continue
                    if m.get("type") == "CANCEL" and m.get("run_token") == args.run_token:
                        cancel_box["hit"] = True
                        if child_pgid is not None:
                            _signal_process_group(child_pgid, signal.SIGTERM)
                        else:
                            try:
                                proc.terminate()
                            except Exception:
                                pass
                        return
                    if m.get("type") in ("READY", "SPAWN_PERMIT"):
                        continue

            watcher = threading.Thread(target=_watch_cancel, daemon=True)
            watcher.start()

            out_b: Optional[bytes] = None
            err_b: Optional[bytes] = None
            try:
                out_b, err_b = proc.communicate(timeout=args.timeout_seconds)
            except subprocess.TimeoutExpired:
                timed_out = True
                process_group_cleared = terminate_process_group(
                    child_pgid, grace_seconds=2.0, proc=proc
                )
                try:
                    out_b, err_b = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    process_group_cleared = terminate_process_group(
                        child_pgid, grace_seconds=0.1, proc=proc
                    )
                    try:
                        out_b, err_b = proc.communicate(timeout=5)
                    except Exception:
                        out_b, err_b = b"", b""

            # Cancel may arrive after the direct child exits but while a
            # descendant in the same process group is still alive.
            if (cancel_box["hit"] or cancel_marker.is_file()) and not timed_out:
                cancelled = True
                process_group_cleared = terminate_process_group(
                    child_pgid, grace_seconds=2.0, proc=proc
                )
                if proc.poll() is None:
                    try:
                        more_out, more_err = proc.communicate(timeout=5)
                        out_b = (out_b or b"") + (more_out or b"")
                        err_b = (err_b or b"") + (more_err or b"")
                    except Exception:
                        pass

            # Final safety net for any remaining group members.
            if child_pgid is not None and _process_group_alive(child_pgid):
                process_group_cleared = terminate_process_group(
                    child_pgid, grace_seconds=0.05, proc=proc
                )

            exit_code = proc.returncode

            if out_b is not None:
                if len(out_b) > args.stdout_max:
                    out_f.write(out_b[: args.stdout_max])
                    out_trunc = True
                else:
                    out_f.write(out_b)
            if err_b is not None:
                if len(err_b) > args.stderr_max:
                    err_f.write(err_b[: args.stderr_max])
                    err_trunc = True
                else:
                    err_f.write(err_b)
    except Exception as exc:
        return _fail(spool, args.execution_id, f"spawn_failed: {exc}", 5)

    result = {
        "execution_id": args.execution_id,
        "ok": (exit_code == 0) and not timed_out and not cancelled,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "cancelled": cancelled,
        "process_group_cleared": process_group_cleared,
        "child_pgid": child_pgid,
        "stdout_truncated": out_trunc,
        "stderr_truncated": err_trunc,
        "stdout_sha256": sha256_hex(stdout_path.read_bytes())
        if stdout_path.is_file()
        else None,
        "stderr_sha256": sha256_hex(stderr_path.read_bytes())
        if stderr_path.is_file()
        else None,
        "ended_at": stamp(),
    }
    atomic_write_json(spool / "result.json", result)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
