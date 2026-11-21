from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

from egavd import store
from egavd.extract import androguard_index as ai
from egavd.extract.proc import ToolRun
from egavd.extract.sigmap import SigMap, parse_soot
from egavd.store import RunPaths

FIX = Path(__file__).parent / "fixtures" / "jadx"
SHA = "c" * 64
S = "java.lang.String"


def _sigmap() -> SigMap:
    return SigMap.from_sources(FIX)


def test_parse_soot() -> None:
    assert parse_soot(f"<a.B$1: void f(int,{S})>") == ("a.B$1", "f", ("int", "String"))
    assert parse_soot("<a.B: void <init>()>") == ("a.B", "<init>", ())
    with pytest.raises(ValueError):
        parse_soot("a.B.f()")


@pytest.mark.parametrize(("sig", "lines"), [
    ("<edu.ex.Main: void <clinit>()>", (11, 13)),
    ("<edu.ex.Main: void <init>()>", (15, 17)),
    ("<edu.ex.Main: void onCreate(android.os.Bundle)>", (19, 29)),  # from @Override
    ("<edu.ex.Main$1: void onClick(android.view.View)>", (24, 27)),  # via "// from class: edu.ex.Main.1"
    (f"<edu.ex.Main: void send({S})>", (31, 33)),
    (f"<edu.ex.Main: void send({S},int)>", (35, 37)),
    ("<edu.ex.Main: void each(java.util.List,java.lang.Object)>", (39, 40)),  # unique-name fallback
    ("<edu.ex.Main$Helper: int value()>", (50, 52)),
    ("<edu.ex.Main$Helper: void <init>()>", (49, 53)),  # implicit constructor -> class span
    ("<edu.ex.Main$1: void <init>(edu.ex.Main)>", (23, 28)),  # anonymous-class constructor -> its body
])
def test_sigmap_lines(sig: str, lines: tuple[int, int]) -> None:
    loc = _sigmap().lookup(sig)
    assert loc is not None and loc.file == "edu/ex/Main.java" and (loc.start_line, loc.end_line) == lines


def test_sigmap_misses() -> None:
    m = _sigmap()
    assert m.lookup("<edu.ex.Main: void access$000(edu.ex.Main)>") is None  # synthetic: no source
    assert m.lookup("<edu.ex.Other: void f()>") is None
    assert m.lookup("not a signature") is None


def test_translated_to_soot() -> None:
    assert ai.translated_to_soot("Landroid/util/Log;->d(Ljava/lang/String; Ljava/lang/String;)I") == \
        f"<android.util.Log: int d({S},{S})>"
    assert ai.translated_to_soot("garbage") is None


FACTS = {"methods": {
    "<edu.ex.Main: void onCreate(android.os.Bundle)>": {
        "access": 4, "calls": [f"<android.util.Log: int d({S},{S})>"], "strings": ["TAG", "created"]},
    "<edu.ex.Main$1: void onClick(android.view.View)>": {
        "access": 1, "calls": [f"<android.util.Log: int i({S},{S})>"], "strings": ["TAG", "clicked\n"]},
    "<edu.ex.Main: void <clinit>()>": {"access": 8, "calls": [], "strings": ['k"ey']},
    "<edu.ex.Main: void broken()>": {"access": 0, "calls": [], "strings": []},
    "<edu.ex.Main: void access$000(edu.ex.Main)>": {"access": 4104, "calls": [], "strings": ["x"]},
}}


def _paths(tmp_path: Path) -> RunPaths:
    run = RunPaths(tmp_path / "run")
    shutil.copytree(FIX, run.apk(SHA).sources)
    return run


def test_build_artifacts(tmp_path: Path) -> None:
    paths = _paths(tmp_path).apk(SHA)
    n, mapped, ok = ai.build_artifacts(FACTS, paths, {"edu.ex.Main"})
    assert (n, mapped, ok) == (5, 4, 3)
    meths = {m["signature"]: m for m in store.read_jsonl(paths.methods, "method")}
    on_create = meths["<edu.ex.Main: void onCreate(android.os.Bundle)>"]
    assert on_create["is_lifecycle"] and on_create["decompiled_ok"] and on_create["start_line"] == 19
    assert not meths["<edu.ex.Main$1: void onClick(android.view.View)>"]["is_lifecycle"]  # not a component
    broken = meths["<edu.ex.Main: void broken()>"]
    assert broken["file"] == "edu/ex/Main.java" and not broken["decompiled_ok"]
    synth = meths["<edu.ex.Main: void access$000(edu.ex.Main)>"]
    assert synth["file"] is None and synth["body_sha256"] is None and not synth["decompiled_ok"]
    recs = store.read_jsonl(paths.strings, "string_ref")
    strings = {(s["value"], s["method_sig"].split(" ")[-1]): s for s in recs}
    assert strings[("created", "onCreate(android.os.Bundle)>")]["line"] == 22
    assert strings[("clicked\n", "onClick(android.view.View)>")]["line"] == 26  # escaped \n matched
    assert strings[('k"ey', "<clinit>()>")]["line"] == 12  # escaped quote matched
    assert strings[("x", "access$000(edu.ex.Main)>")]["line"] is None
    cg = store.read_json(paths.callgraph, "callgraph")
    click = "<edu.ex.Main$1: void onClick(android.view.View)>"
    assert [click, f"<android.util.Log: int i({S},{S})>"] in cg["edges"]
    assert f"<android.util.Log: int d({S},{S})>" in cg["nodes"]


def test_build_artifacts_is_deterministic(tmp_path: Path) -> None:
    a, b = _paths(tmp_path / "a").apk(SHA), _paths(tmp_path / "b").apk(SHA)
    ai.build_artifacts(FACTS, a, set())
    shuffled = {"methods": dict(reversed(list(FACTS["methods"].items())))}
    ai.build_artifacts(shuffled, b, set())
    for name in ("methods.jsonl", "strings.jsonl", "callgraph.json"):
        assert (a.artifacts / name).read_bytes() == (b.artifacts / name).read_bytes()


def test_build_index_runs_worker_with_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, object] = {}

    def fake(tool: str, cmd: list[str], timeout_s: float, cwd: Path | None = None) -> ToolRun:
        seen.update(cmd=cmd, timeout=timeout_s)
        Path(cmd[-1]).write_text(json.dumps(FACTS), encoding="utf-8")
        return ToolRun(tool, cmd, 0, 0.5, False, "")

    monkeypatch.setattr(ai, "run_tool", fake)
    paths = _paths(tmp_path).apk(SHA)
    res = ai.build_index(tmp_path / "x.apk", paths, timeout_s=42)
    assert res.usable and res.methods == 5 and seen["timeout"] == 42
    assert seen["cmd"][:3] == [sys.executable, "-m", "egavd.extract.androguard_index"]  # type: ignore[index]
    assert not (paths.root / ".work" / "androguard").exists()


def test_build_index_reports_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ai, "run_tool", lambda tool, cmd, t, cwd=None: ToolRun(tool, cmd, None, t, True, ""))
    res = ai.build_index(tmp_path / "x.apk", _paths(tmp_path).apk(SHA), timeout_s=1)
    assert not res.usable and res.run.timed_out
