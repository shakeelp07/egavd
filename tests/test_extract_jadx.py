from __future__ import annotations

from pathlib import Path

import pytest

from egavd.extract import jadx
from egavd.extract.proc import ToolRun
from egavd.store import RunPaths

SHA = "f" * 64
GOOD = "package a;\nclass A { void f() { } }\n"
BAD = "package a;\nclass B {\n    /* Code decompiled incorrectly, please refer to instructions dump. */\n}\n"


def _fake(monkeypatch: pytest.MonkeyPatch, files: dict[str, str], timed_out: bool = False,
          stderr: str = "") -> list[list[str]]:
    calls: list[list[str]] = []

    def fake(tool: str, cmd: list[str], timeout_s: float, cwd: Path | None = None) -> ToolRun:
        calls.append(cmd)
        out = Path(cmd[cmd.index("-ds") + 1])
        for rel, text in files.items():
            (out / rel).parent.mkdir(parents=True, exist_ok=True)
            (out / rel).write_text(text, encoding="utf-8")
        return ToolRun(tool, cmd, None if timed_out else 0, 1.0, timed_out, stderr)

    monkeypatch.setattr(jadx, "run_tool", fake)
    return calls


def test_decompile_counts_and_flags(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _fake(monkeypatch, {"a/A.java": GOOD, "a/B.java": BAD},
                  stderr="INFO  - progress: 1 of 2 (50%)\rERROR - failed to decode a.B\n")
    paths = RunPaths(tmp_path).apk(SHA)
    stale = paths.sources / "old" / "Stale.java"
    stale.parent.mkdir(parents=True)
    stale.write_text("x", encoding="utf-8")
    res = jadx.decompile(tmp_path / "x.apk", paths, 600, ["--show-bad-code", "--no-res"])
    assert (res.java_files, res.flagged_files, res.usable) == (2, 1, True)
    assert not stale.exists()  # earlier output removed first
    assert res.run.error_tail == "ERROR - failed to decode a.B"
    assert calls[0][:2] == ["jadx", "-ds"]
    assert calls[0][-3:] == ["--show-bad-code", "--no-res", str(tmp_path / "x.apk")]
    status = res.to_status()
    assert status["java_files"] == 2 and status["usable"] is True and status["exit_code"] == 0


def test_timeout_discards_partial_sources(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake(monkeypatch, {"a/A.java": GOOD}, timed_out=True)
    paths = RunPaths(tmp_path).apk(SHA)
    res = jadx.decompile(tmp_path / "x.apk", paths, 1, [])
    assert not res.usable and res.java_files == 0 and not paths.sources.exists()


def test_no_sources_is_not_usable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake(monkeypatch, {})
    res = jadx.decompile(tmp_path / "x.apk", RunPaths(tmp_path).apk(SHA), 60, [])
    assert not res.usable and res.run.exit_code == 0
