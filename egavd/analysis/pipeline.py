"""Analysis stage driver: manifest rules, Semgrep, FlowDroid, candidates per APK (M3)."""

from __future__ import annotations

import logging
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from egavd.analysis.candidates import build_candidates
from egavd.analysis.flowdroid import Categories, load_categories, run_flowdroid
from egavd.analysis.manifest_rules import run_manifest_rules
from egavd.analysis.semgrep import run_semgrep
from egavd.config import Config
from egavd.extract.pipeline import read_status, write_status
from egavd.store import RunPaths

log = logging.getLogger(__name__)
ANALYSIS_STAGES = ("manifest_rules", "semgrep", "flowdroid", "candidates")


def analyze_apk(
    apk: Path,
    run: RunPaths,
    sha: str,
    cfg: Config,
    cats: Categories,
    flowdroid_gate: threading.Semaphore | None = None,
) -> dict[str, Any]:
    """Run the analysis stages for one extracted APK; never raises for one APK's failure."""
    paths = run.apk(sha)
    status = read_status(paths)
    if not status or not status.get("complete"):
        log.warning("%s: extract incomplete; analysis skipped", sha[:8])
        stages = dict(status["stages"]) if status else {}
        stages["candidates"] = {"usable": False, "post_error": "extract incomplete"}
        return write_status(paths, sha, stages)
    stages = dict(status["stages"])

    def guard(name: str, fn: Any) -> None:
        try:
            stages[name] = fn()
        except Exception as exc:  # golden rule 6
            log.exception("%s: stage %s crashed", sha[:8], name)
            stages[name] = {"usable": False, "post_error": f"{type(exc).__name__}: {exc}"[-2000:]}

    guard("manifest_rules", lambda: {"usable": True, "findings": run_manifest_rules(paths)})
    guard("semgrep", lambda: run_semgrep(paths, cfg.tools.semgrep).to_status())

    def fd() -> dict[str, Any]:
        if flowdroid_gate is None:
            return run_flowdroid(apk, paths, cfg.tools.flowdroid, cats).to_status()
        with flowdroid_gate:
            return run_flowdroid(apk, paths, cfg.tools.flowdroid, cats).to_status()

    guard("flowdroid", fd)
    guard(
        "candidates",
        lambda: {"usable": True, "count": build_candidates(paths, sha, cfg.classes.keys(), cats)},
    )
    return write_status(paths, sha, stages)


def batch_analysis(
    apks: list[tuple[str, Path]],
    run: RunPaths,
    cfg: Config,
    workers: int = 3,
    flowdroid_parallel: int = 1,
    force: bool = False,
) -> dict[str, int]:
    cats = load_categories()
    gate = threading.Semaphore(max(1, flowdroid_parallel))
    counts = {"total": len(apks), "skipped": 0, "done": 0, "failed": 0}
    todo = []
    for sha, path in apks:
        st = read_status(run.apk(sha))
        if st and st["stages"].get("candidates", {}).get("usable") and not force:
            counts["skipped"] += 1
        else:
            todo.append((sha, path))
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futs = {pool.submit(analyze_apk, path, run, sha, cfg, cats, gate): sha for sha, path in todo}
        for i, fut in enumerate(as_completed(futs), 1):
            sha = futs[fut]
            st = fut.result()
            ok = st["stages"].get("candidates", {}).get("usable", False)
            counts["done" if ok else "failed"] += 1
            fdst = st["stages"].get("flowdroid", {})
            log.info(
                "[%d/%d] %s candidates=%s flowdroid=%s",
                i,
                len(todo),
                sha[:12],
                st["stages"].get("candidates", {}).get("count"),
                fdst.get("termination_state"),
            )
    return counts
