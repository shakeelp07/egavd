from __future__ import annotations

import re
import shutil
from pathlib import Path

from egavd.dataset.ingest import ApkRecord
from egavd.dataset.javasrc import ANON, find_anchor
from egavd.dataset.prefill import ApkView, DexMethod, resolve_method_by_package
from egavd.dataset.prefill_droidbench import app_header, prefill_droidbench, sink_lines

FIX = Path(__file__).parent / "fixtures" / "droidbench" / "MainActivity.java"


def _raw(tmp_path: Path) -> Path:
    raw = tmp_path / "raw"
    d = raw.joinpath("DroidBench", "projects", "Threading", "Fixture1", "app", "src", "main", "java", "de",
                     "ecspride")
    d.mkdir(parents=True)
    shutil.copy(FIX, d / "MainActivity.java")
    return raw


def test_header_and_sink_lines(tmp_path: Path) -> None:
    raw = _raw(tmp_path)
    f = next(raw.rglob("MainActivity.java"))
    assert app_header([f]) == (2, "Device id is leaked to the log from a thread and via SMS.")
    got = [(s.line, s.category, s.marker) for s in sink_lines(raw, f)]
    assert got == [(15, "log", "leak"), (19, "sms", "leak")]  # "no leak" and uncommented calls skipped


def test_nested_new_is_anonymous() -> None:
    src = FIX.read_text(encoding="utf-8")
    (loc, _), = find_anchor(src, re.compile(r"Log\.d\("))
    assert loc.class_path == ("MainActivity", ANON + "1") and loc.method == "run"


def test_prefill_droidbench_labels(tmp_path: Path) -> None:
    raw = _raw(tmp_path)
    apk = ApkRecord(sha256="d" * 64, source="droidbench", app_name="Fixture1",
                    family="droidbench/Threading/Fixture", has_source=True,
                    raw_path="DroidBench/apk/Threading/Fixture1.apk")
    sig = "<de.ecspride.MainActivity$1: void run()>"
    view = ApkView([DexMethod("de.ecspride.MainActivity$1", "run", sig)], frozenset())
    res, cats = prefill_droidbench(raw, [apk], lambda a: view)
    assert cats == {"log": 1, "sms": 1}
    assert [(lab["class_id"], lab["method_signature"], lab["is_vulnerable"]) for lab in res.labels] == [
        ("log_leak", sig, True)]  # the SMS sink's method (onCreate) is not in this fake dex
    assert any("onCreate" in m for m in res.misses)
    assert "@number_of_leaks=2, commented sinks=2" in res.labels[0]["notes"]


def test_package_fallback_requires_a_unique_match() -> None:
    src = "package a.b;\nclass Button5 { void send(View v) { x(); } }\n"
    (loc, _), = find_anchor(src, re.compile(r"x\(\)"))
    b1 = "<a.b.Button1: void send(android.view.View)>"
    one = ApkView([DexMethod("a.b.Button1", "send", b1)], frozenset())
    assert resolve_method_by_package(loc, one) == ["<a.b.Button1: void send(android.view.View)>"]
    two = ApkView(one.methods + [DexMethod("a.b.Other", "send", "<a.b.Other: void send(android.view.View)>")],
                  frozenset())
    assert resolve_method_by_package(loc, two) == []
