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
