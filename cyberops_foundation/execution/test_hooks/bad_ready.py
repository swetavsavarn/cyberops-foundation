"""
Test supervisor that emits a READY with a mismatched run_token.

Used only when ExecutionConfig.supervisor_module points here.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from ..spool import atomic_write_json, stamp


def main(argv: list[str] | None = None) -> int:
    # Minimal parse for --spool / --execution-id / --run-token
    args = list(argv if argv is not None else sys.argv[1:])
    spool = None
    eid = "unknown"
    for i, a in enumerate(args):
        if a == "--spool" and i + 1 < len(args):
            spool = Path(args[i + 1])
        if a == "--execution-id" and i + 1 < len(args):
            eid = args[i + 1]
    if spool is None:
        return 2
    spool.mkdir(parents=True, exist_ok=True)
    sys.stdout.write(
        json.dumps(
            {
                "type": "READY",
                "execution_id": eid,
                "run_token": "INTENTIONAL_MISMATCH",
                "executable_realpath": "/dev/null",
                "executable_content_sha256": "0" * 64,
                "argv": [],
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    )
    sys.stdout.flush()
    # Wait for ABORT
    line = sys.stdin.readline()
    atomic_write_json(
        spool / "result.json",
        {
            "execution_id": eid,
            "ok": False,
            "error": "aborted",
            "reason": "test_bad_ready",
            "ended_at": stamp(),
        },
    )
    return 4


if __name__ == "__main__":
    raise SystemExit(main())
