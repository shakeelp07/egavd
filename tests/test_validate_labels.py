from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from egavd.config import load_config
from egavd.dataset.ingest import read_index
from egavd.dataset.labels import SOOT_SIG, LabelReport, validate_labels

ROOT = Path(__file__).parents[1]
FIX = ROOT / "tests" / "fixtures" / "labels"
INDEX = {r.sha256: r for r in read_index(FIX / "apk_index.csv")}
CLASSES = load_config(ROOT / "configs" / "default.yaml").classes
GOOD = [json.loads(line) for line in (FIX / "labels.jsonl").read_text(encoding="utf-8").splitlines()]


def _run(tmp_path: Path, labels: list[dict | str], strict: bool = False) -> LabelReport:
    p = tmp_path / "labels.jsonl"
    lines = [x if isinstance(x, str) else json.dumps(x) for x in labels]
    p.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    return validate_labels(p, INDEX, CLASSES, strict=strict)


def _bad(**kw: object) -> dict:
    lab = dict(GOOD[0])
    for k, v in kw.items():
        if v is None:
            lab.pop(k, None)
        else:
            lab[k] = v
    return lab


def test_good_fixture_passes_strict() -> None:
    rep = validate_labels(FIX / "labels.jsonl", INDEX, CLASSES, strict=True)
    assert rep.ok and not rep.warnings and len(rep.labels) == 3
    counts = rep.counts()
    assert counts["vulnerable"] == {"weak_crypto": 1, "exported_component": 1}
    assert counts["secure"] == {"weak_crypto": 1}


@pytest.mark.parametrize(("label", "expect"), [
    (_bad(label_id="L-12345678-1"), "embed apk_sha256"),
    (_bad(label_id="L-aaaaaaaa-9", apk_sha256="d" * 64), "not in apk_index"),
    (_bad(source="droidbench"), "index source"),
    (_bad(family="other"), "index family"),
    (_bad(family=None), "index family"),
    (_bad(class_id="task_hijack"), "unknown class_id"),
    (_bad(cwe=["CWE-89"]), "not allowed for weak_crypto"),
    (_bad(method_signature=None), "needs a method_signature"),
    (_bad(method_signature="MainActivity.encrypt"), "not Soot format"),
    (_bad(is_vulnerable=False), "contradicts APK variant"),
    (_bad(labelled_by=None), "needs labelled_by"),
    (_bad(review_method=None), "needs review_method"),
    (_bad(review_method="ai"), "ai:<model>"),
    (_bad(labelled_by="ai:gpt-pro"), "needs a human"),
    (_bad(confirmed=False, review_method="human"), "only set on confirmed"),
    (_bad(producer="x"), "schema"),
    (_bad(label_id="L-cccccccc-1", apk_sha256="c" * 64), "malicious"),
    ("{not json", "invalid JSON"),
])
def test_each_rule_rejects(tmp_path: Path, label: dict | str, expect: str) -> None:
    rep = _run(tmp_path, [label])
    assert not rep.ok and any(expect in str(e) for e in rep.errors), rep.errors
    assert rep.labels == []


def test_exported_component_needs_component(tmp_path: Path) -> None:
    lab = dict(GOOD[1])
    del lab["component"]
    rep = _run(tmp_path, [lab])
    assert any("needs a component" in str(e) for e in rep.errors)


def test_duplicates(tmp_path: Path) -> None:
    rep = _run(tmp_path, [GOOD[0], GOOD[0]])
    msgs = [str(e) for e in rep.errors]
    assert any("duplicate label_id (first on line 1)" in m for m in msgs)
    assert any("same APK/class/method/component as line 1" in m for m in msgs)
    assert all(m.startswith("line 2") for m in msgs)


def test_warnings_become_errors_when_strict(tmp_path: Path) -> None:
    lab = _bad(confirmed=False, reachability_tier=None, review_method=None)
    rep = _run(tmp_path, [lab])
    assert rep.ok and len(rep.warnings) == 2 and len(rep.labels) == 1
    rep = _run(tmp_path, [lab], strict=True)
    assert not rep.ok and len(rep.errors) == 2


def test_blank_lines_ignored(tmp_path: Path) -> None:
    assert _run(tmp_path, [GOOD[0], "", GOOD[2]], strict=True).ok


@pytest.mark.parametrize("sig", ["<a.B: void c()>", "<a.B$1: java.lang.String[] go(int,a.C)>",
                                 "<a.B: void <init>(android.content.Context)>", "<a.B: void <clinit>()>"])
def test_soot_signatures_accepted(sig: str) -> None:
    assert SOOT_SIG.match(sig)


@pytest.mark.parametrize("sig", ["a.B.c()", "<a.B: c()>", "<a.B:void c()>", "<a.B: void c(int, a.C)>"])
def test_non_soot_signatures_rejected(sig: str) -> None:
    assert not SOOT_SIG.match(sig)


def _script(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(ROOT / "scripts" / "validate_labels.py"),
                           "--index", str(FIX / "apk_index.csv"), *args],
                          capture_output=True, text=True, timeout=120, cwd=ROOT)


def test_script_exit_codes(tmp_path: Path) -> None:
    ok = _script("--labels", str(FIX / "labels.jsonl"), "--strict")
    assert ok.returncode == 0, ok.stderr
    assert "3 valid labels: 2 vulnerable, 1 secure-twin; 0 errors" in ok.stderr
    bad = tmp_path / "l.jsonl"
    bad.write_text(json.dumps(_bad(cwe=["CWE-89"])) + "\n", encoding="utf-8")
    assert _script("--labels", str(bad)).returncode == 1
    assert _script("--labels", str(tmp_path / "missing.jsonl")).returncode == 1
