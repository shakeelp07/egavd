from __future__ import annotations

from pathlib import Path

import pytest

from egavd import store
from egavd.config import load_config
from egavd.extract import pipeline
from egavd.extract.proc import ToolRun
from egavd.store import RunPaths

ROOT = Path(__file__).parents[1]
CFG = load_config(ROOT / "configs" / "default.yaml")


def test_obfuscation_ratio() -> None:
    names = [f"a.b.{c}" for c in "abcdefghijkl"] + ["android.support.v4.Foo", "com.x.LongName"]
    ratio, suspected = pipeline.obfuscation_ratio(names)
    assert suspected and ratio == round(12 / 13, 4)
    assert pipeline.obfuscation_ratio(["com.x.Main", "com.x.Helper"]) == (0.0, False)
    assert pipeline.obfuscation_ratio(["android.app.Activity"]) == (None, False)


class _R:
    def __init__(self, usable: bool) -> None:
        self.usable, self.ok = usable, usable

    def to_status(self) -> dict:
        return {"usable": self.usable}


def _stub(monkeypatch: pytest.MonkeyPatch, jadx_ok: bool = True, crash: bool = False) -> list[str]:
    calls: list[str] = []

    def apktool(apk: Path, paths: object, t: float) -> ToolRun:
        calls.append("apktool")
        return ToolRun("apktool", [], 0, 0.1, False, "")

    def jadx(apk: Path, paths: object, t: float, args: list[str]) -> _R:
        calls.append("jadx")
        if crash:
            raise RuntimeError("boom")
        return _R(jadx_ok)

    def index(apk: Path, paths: object, t: float) -> _R:
        calls.append("androguard")
        return _R(True)

    monkeypatch.setattr(pipeline, "extract_manifest", apktool)
    monkeypatch.setattr(pipeline, "decompile", jadx)
    monkeypatch.setattr(pipeline, "build_index", index)
    return calls


def test_extract_apk_status(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _stub(monkeypatch)
    run = RunPaths(tmp_path)
    st = pipeline.extract_apk(tmp_path / "a.apk", run, CFG, sha="a" * 64)
    assert st["complete"] and set(st["stages"]) == {"apktool", "jadx", "androguard"}
    assert store.read_json(run.apk("a" * 64).status, "status")["complete"]


def test_crashing_stage_is_recorded_not_raised(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _stub(monkeypatch, crash=True)
    st = pipeline.extract_apk(tmp_path / "a.apk", RunPaths(tmp_path), CFG, sha="b" * 64)
    assert not st["complete"] and "RuntimeError: boom" in st["stages"]["jadx"]["post_error"]
    assert calls == ["apktool", "jadx", "androguard"]  # later stages still attempted


def test_batch_resumes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _stub(monkeypatch)
    run = RunPaths(tmp_path)
    apks = [("c" * 64, tmp_path / "c.apk"), ("d" * 64, tmp_path / "d.apk")]
    assert pipeline.batch_extract(apks, run, CFG, workers=2)["complete"] == 2
    n = len(calls)
    counts = pipeline.batch_extract(apks, run, CFG, workers=2)
    assert counts["skipped"] == 2 and len(calls) == n  # nothing re-run
    assert pipeline.batch_extract(apks, run, CFG, workers=1, force=True)["skipped"] == 0


def test_lookup(tmp_path: Path) -> None:
    run = RunPaths(tmp_path)
    sha = "e" * 64
    rec = {"signature": "<a.B: void c()>", "class_name": "a.B", "file": "a/B.java", "start_line": 3,
           "end_line": 5, "body_sha256": None, "decompiled_ok": True, "is_lifecycle": False}
    store.write_jsonl(run.apk(sha).methods, [rec], "method")
    hits = pipeline.lookup(run, "<a.B: void c()>")
    assert hits and hits[0]["apk_sha256"] == sha and hits[0]["start_line"] == 3
    assert pipeline.lookup(run, "<a.B: void d()>") == []
