"""Apktool wrapper: decode the manifest + resources and write ``artifacts/manifest.{xml,json}`` (M2).

The command and kept outputs are recorded in docs/DECISIONS.md. Runs inside the Docker image.
"""

from __future__ import annotations

import logging
import shutil
from dataclasses import replace
from pathlib import Path

from egavd import store
from egavd.extract.manifest import parse_manifest
from egavd.extract.proc import ToolRun, run_tool
from egavd.store import ApkPaths

log = logging.getLogger(__name__)
APKTOOL = "apktool"


def decode_cmd(apk: Path, work: Path) -> list[str]:
    return [APKTOOL, "d", "-f", "-s", "--no-assets", "-j", "1", "-p", str(work / "framework"),
            "-o", str(work / "out"), str(apk)]


def collect_outputs(out_dir: Path, paths: ApkPaths) -> None:
    """Copy the decoded manifest and res/xml into the artifact store and write manifest.json."""
    manifest_src = out_dir / "AndroidManifest.xml"
    if not manifest_src.is_file():
        raise FileNotFoundError(f"apktool produced no AndroidManifest.xml in {out_dir}")
    paths.artifacts.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(manifest_src, paths.manifest_xml)
    res_xml = out_dir / "res" / "xml"
    if res_xml.is_dir():
        dest = paths.artifacts / "res" / "xml"
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(res_xml, dest)
    yml = out_dir / "apktool.yml"
    yml_text = yml.read_text(encoding="utf-8", errors="replace") if yml.is_file() else None
    manifest = parse_manifest(paths.manifest_xml.read_bytes(), yml_text)
    store.write_json(paths.manifest_json, manifest, "manifest")


def extract_manifest(apk: Path, paths: ApkPaths, timeout_s: float) -> ToolRun:
    """Decode ``apk`` and fill the manifest artifacts. Never raises for tool failures (see ToolRun)."""
    work = paths.root / ".work" / "apktool"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    run = run_tool("apktool", decode_cmd(apk, work), timeout_s)
    try:
        if run.ok:
            try:
                collect_outputs(work / "out", paths)
            except (OSError, ValueError, SyntaxError) as exc:  # bad XML, schema failure, missing file
                log.error("%s: manifest post-processing failed: %s", apk.name, exc)
                return replace(run, post_error=str(exc)[-2000:])
        return run
    finally:
        shutil.rmtree(work, ignore_errors=True)
