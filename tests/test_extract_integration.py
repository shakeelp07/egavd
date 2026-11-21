"""M2 integration: real Apktool on Ghera APKs (run inside Docker: make test-integration)."""

from __future__ import annotations

from pathlib import Path

import pytest

from egavd import store
from egavd.dataset.ingest import read_index
from egavd.extract.apktool import extract_manifest
from egavd.store import RunPaths

pytestmark = pytest.mark.integration
ROOT = Path(__file__).parents[1]
INDEX = ROOT / "data" / "apk_index.csv"
APKS = ROOT / "data" / "apks"


def _ghera_apks(n: int = 3) -> list:  # type: ignore[type-arg]
    if not INDEX.is_file():
        pytest.skip("data/apk_index.csv missing")
    recs = [r for r in read_index(INDEX) if r.source == "ghera" and (APKS / f"{r.sha256}.apk").is_file()]
    if len(recs) < n:
        pytest.skip("Ghera APKs not ingested")
    return sorted(recs, key=lambda r: r.raw_path)[:n]


def test_apktool_manifest_on_ghera(tmp_path: Path) -> None:
    for rec in _ghera_apks():
        outs = []
        for i in range(2):
            paths = RunPaths(tmp_path / f"run{i}").apk(rec.sha256)
            run = extract_manifest(APKS / f"{rec.sha256}.apk", paths, timeout_s=300)
            assert run.ok, (rec.raw_path, run.error_tail, run.post_error)
            m = store.read_json(paths.manifest_json, "manifest")
            assert m["package"] == rec.package and m["components"]
            outs.append((paths.manifest_xml.read_bytes(), paths.manifest_json.read_bytes()))
        assert outs[0] == outs[1], f"{rec.raw_path}: apktool output is not reproducible"


def _tree(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def test_jadx_on_ghera(tmp_path: Path) -> None:
    from egavd.config import load_config
    from egavd.extract.jadx import decompile

    cfg = load_config(ROOT / "configs" / "default.yaml").tools.jadx
    for rec in _ghera_apks():
        trees = []
        for i in range(2):
            paths = RunPaths(tmp_path / f"j{i}").apk(rec.sha256)
            res = decompile(APKS / f"{rec.sha256}.apk", paths, cfg.timeout_s, cfg.args)
            assert res.usable, (rec.raw_path, res.run.error_tail)
            pkg_dir = paths.sources.joinpath(*rec.package.split("."))
            assert any(pkg_dir.rglob("*.java")), f"{rec.raw_path}: no sources for {rec.package}"
            trees.append(_tree(paths.sources))
        assert trees[0] == trees[1], f"{rec.raw_path}: JADX output is not reproducible"


def test_index_on_ghera(tmp_path: Path) -> None:
    from egavd.config import load_config
    from egavd.extract.androguard_index import build_index
    from egavd.extract.jadx import decompile

    cfg = load_config(ROOT / "configs" / "default.yaml").tools
    drafts = ROOT / "data" / "labels.draft.jsonl"
    label_sigs: dict[str, set[str]] = {}
    if drafts.is_file():
        for lab in store.read_jsonl(drafts, "label"):
            if lab.get("method_signature"):
                label_sigs.setdefault(lab["apk_sha256"], set()).add(lab["method_signature"])
    for rec in _ghera_apks():
        outs = []
        for i in range(2):
            paths = RunPaths(tmp_path / f"i{i}").apk(rec.sha256)
            apk = APKS / f"{rec.sha256}.apk"
            assert extract_manifest(apk, paths, cfg.apktool.timeout_s).ok
            assert decompile(apk, paths, cfg.jadx.timeout_s, cfg.jadx.args).usable
            res = build_index(apk, paths, cfg.androguard.timeout_s)
            assert res.usable, (rec.raw_path, res.run.error_tail, res.run.post_error)
            meths = {m["signature"]: m for m in store.read_jsonl(paths.methods, "method")}
            own = [m for m in meths.values() if m["class_name"].startswith(rec.package + ".")
                   and "$" not in m["signature"].split("(")[0].split(" ")[-1]]  # skip access$NNN etc.
            mapped = sum(1 for m in own if m["file"])
            assert own and mapped / len(own) >= 0.9, (rec.raw_path, mapped, len(own))
            for sig in label_sigs.get(rec.sha256, set()):
                assert sig in meths and meths[sig]["file"], (rec.raw_path, sig)
            outs.append(tuple((paths.artifacts / n).read_bytes()
                              for n in ("methods.jsonl", "strings.jsonl", "callgraph.json")))
        assert outs[0] == outs[1], f"{rec.raw_path}: index is not reproducible"


def test_semgrep_rules_fixture() -> None:
    import subprocess

    res = subprocess.run(["semgrep", "--test", "--config", str(ROOT / "rules" / "semgrep"),
                          str(ROOT / "tests" / "fixtures" / "semgrep"), "--metrics=off", "--disable-version-check"],
                         capture_output=True, text=True, timeout=600)
    assert "All tests passed" in res.stdout + res.stderr, res.stdout[-2000:] + res.stderr[-2000:]
