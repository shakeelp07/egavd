"""JADX wrapper: decompile an APK to ``artifacts/sources/`` (M2). Command recorded in docs/DECISIONS.md."""

from __future__ import annotations

import logging
import shutil
from collections.abc import Sequence
from dataclasses import dataclass, replace
from pathlib import Path

from egavd.extract.proc import TAIL_CHARS, ToolRun, run_tool
from egavd.store import ApkPaths

log = logging.getLogger(__name__)
JADX = "jadx"
THREADS = 4
# Comments JADX writes into a file when it could not decompile something cleanly
FLAG_MARKERS = ("Code decompiled incorrectly", "JADX WARNING", "JADX WARN", "Method dump skipped",
                "Code restructure failed")


@dataclass(frozen=True)
class JadxResult:
    run: ToolRun
    java_files: int
    flagged_files: int  # files containing JADX failure/warning comments

    @property
    def usable(self) -> bool:
        return not self.run.timed_out and self.run.post_error is None and self.java_files > 0

    def to_status(self) -> dict[str, object]:
        return {**self.run.to_status(), "java_files": self.java_files, "flagged_files": self.flagged_files,
                "usable": self.usable}


def decompile_cmd(apk: Path, out: Path, extra_args: Sequence[str]) -> list[str]:
    return [JADX, "-ds", str(out), "-j", str(THREADS), "--log-level", "error", *extra_args, str(apk)]


def _clean_tail(text: str) -> str:
    """Drop JADX progress lines so the tail keeps the real errors."""
    parts = [p for p in text.replace("\r", "\n").split("\n") if p.strip() and "progress:" not in p]
    return "\n".join(parts)[-TAIL_CHARS:]


def count_files(sources: Path) -> tuple[int, int]:
    java = flagged = 0
    for f in sources.rglob("*.java"):
        java += 1
        text = f.read_text(encoding="utf-8", errors="replace")
        if any(m in text for m in FLAG_MARKERS):
            flagged += 1
    return java, flagged


def decompile(apk: Path, paths: ApkPaths, timeout_s: float, extra_args: Sequence[str]) -> JadxResult:
    """Decompile ``apk`` into ``paths.sources``. Never raises for tool failures."""
    if paths.sources.exists():
        shutil.rmtree(paths.sources)
    paths.artifacts.mkdir(parents=True, exist_ok=True)
    run = run_tool("jadx", decompile_cmd(apk, paths.sources, extra_args), timeout_s)
    run = replace(run, error_tail=_clean_tail(run.error_tail))
    if run.timed_out:
        shutil.rmtree(paths.sources, ignore_errors=True)  # partial output would look complete later
        return JadxResult(run, 0, 0)
    try:
        java, flagged = count_files(paths.sources) if paths.sources.is_dir() else (0, 0)
    except OSError as exc:
        return JadxResult(replace(run, post_error=str(exc)[-TAIL_CHARS:]), 0, 0)
    if java == 0:
        log.error("%s: JADX wrote no Java sources (exit %s)", apk.name, run.exit_code)
    elif flagged:
        log.info("%s: %d of %d decompiled files carry JADX failure comments", apk.name, flagged, java)
    return JadxResult(run, java, flagged)
