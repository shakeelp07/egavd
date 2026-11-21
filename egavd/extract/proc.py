"""Run an external tool with a hard timeout and capture what status.json needs (golden rule 6)."""

from __future__ import annotations

import logging
import subprocess
import time
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)
TAIL_CHARS = 2000


@dataclass(frozen=True)
class ToolRun:
    tool: str
    cmd: list[str]
    exit_code: int | None  # None when the process could not be started
    duration_s: float
    timed_out: bool
    error_tail: str
    post_error: str | None = None  # the tool succeeded but turning its output into artifacts failed

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out and self.post_error is None

    def to_status(self) -> dict[str, Any]:
        d = asdict(self)
        d["duration_s"] = round(self.duration_s, 3)
        return d


def run_tool(tool: str, cmd: Sequence[str], timeout_s: float, cwd: Path | None = None) -> ToolRun:
    """Never raises for tool failures: a timeout or non-zero exit is reported in the result."""
    start = time.monotonic()
    args = [str(c) for c in cmd]
    try:
        res = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=timeout_s,
                             cwd=cwd, check=False)
    except subprocess.TimeoutExpired as exc:
        err: Any = exc.stderr or ""
        text = err.decode(errors="replace") if isinstance(err, bytes) else str(err)
        log.warning("%s timed out after %ss", tool, timeout_s)
        return ToolRun(tool, args, None, time.monotonic() - start, True, text[-TAIL_CHARS:])
    except OSError as exc:
        log.error("%s could not be started: %s", tool, exc)
        return ToolRun(tool, args, None, time.monotonic() - start, False, str(exc))
    tail = (res.stderr or "") + ("" if res.returncode == 0 else (res.stdout or ""))
    return ToolRun(tool, args, res.returncode, time.monotonic() - start, False, tail[-TAIL_CHARS:])
