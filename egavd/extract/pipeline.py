"""Extract stage driver: apktool -> jadx -> androguard index, with status.json per APK (M2)."""

from __future__ import annotations

import hashlib
import logging
import re
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from egavd import store
from egavd.config import Config
from egavd.extract.androguard_index import build_index
from egavd.extract.apktool import extract_manifest
from egavd.extract.jadx import decompile
from egavd.store import ApkPaths, RunPaths

log = logging.getLogger(__name__)
EXTRACT_STAGES = ("apktool", "jadx", "androguard")
LIBRARY_PREFIXES = ("android.", "androidx.", "java.", "javax.", "kotlin.", "kotlinx.", "com.google.",
                    "dalvik.", "org.apache.", "org.json.", "org.xml.", "org.w3c.", "junit.", "org.junit.")


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def obfuscation_ratio(class_names: Iterable[str]) -> tuple[float | None, bool]:
    """Share of app classes with a simple name of ≤2 characters (ProGuard/R8 style names)."""
    app = {c for c in class_names if not c.startswith(LIBRARY_PREFIXES)}
    if not app:
        return None, False
    short = sum(1 for c in app if len(re.split(r"[.$]", c)[-1]) <= 2)
    ratio = short / len(app)
    return round(ratio, 4), len(app) >= 10 and ratio >= 0.5


def read_status(paths: ApkPaths) -> dict[str, Any] | None:
    if not paths.status.is_file():
        return None
    try:
        return store.read_json(paths.status, "status")
    except (ValueError, OSError):
        return None


def write_status(paths: ApkPaths, sha: str, stages: dict[str, dict[str, Any]]) -> dict[str, Any]:
    complete = all(stages.get(s, {}).get("usable") for s in EXTRACT_STAGES)
    ratio, suspected = None, False
    if paths.methods.is_file():
        names = (m["class_name"] for m in store.read_jsonl(paths.methods, "method"))
        ratio, suspected = obfuscation_ratio(names)
    status = {"apk_sha256": sha, "stages": stages, "complete": complete, "obfuscation_suspected": suspected,
              "obfuscation_ratio": ratio, "updated_at": store.utc_now()}
    store.write_json(paths.status, status, "status")
    return status


def extract_apk(apk: Path, run: RunPaths, cfg: Config, sha: str | None = None) -> dict[str, Any]:
    """Run every extract stage for one APK and write its status.json. Never raises for one APK's failure."""
    sha = sha or sha256_of(apk)
    paths = run.apk(sha)
    paths.root.mkdir(parents=True, exist_ok=True)
    old = read_status(paths)
    stages: dict[str, dict[str, Any]] = dict(old["stages"]) if old else {}
    tools = cfg.tools
    steps: list[tuple[str, Callable[[], dict[str, Any]]]] = [
        ("apktool", lambda: {**(r := extract_manifest(apk, paths, tools.apktool.timeout_s)).to_status(),
                             "usable": r.ok}),
        ("jadx", lambda: decompile(apk, paths, tools.jadx.timeout_s, tools.jadx.args).to_status()),
        ("androguard", lambda: build_index(apk, paths, tools.androguard.timeout_s).to_status()),
    ]
    for name, step in steps:
        try:
            stages[name] = step()
        except Exception as exc:  # golden rule 6: one APK never crashes the batch
            log.exception("%s: stage %s crashed", sha[:8], name)
            stages[name] = {"usable": False, "post_error": f"{type(exc).__name__}: {exc}"[-2000:]}
    return write_status(paths, sha, stages)


def batch_extract(apks: list[tuple[str, Path]], run: RunPaths, cfg: Config, workers: int = 4,
                  force: bool = False) -> dict[str, int]:
    """Extract many APKs; skips ones already complete unless ``force``. Returns counts."""
    todo = []
    counts = {"total": len(apks), "skipped": 0, "complete": 0, "incomplete": 0}
    for sha, path in apks:
        st = read_status(run.apk(sha))
        if st and st.get("complete") and not force:
            counts["skipped"] += 1
            counts["complete"] += 1
        else:
            todo.append((sha, path))
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = {pool.submit(extract_apk, path, run, cfg, sha): sha for sha, path in todo}
        for i, fut in enumerate(as_completed(futures), 1):
            sha = futures[fut]
            try:
                ok = fut.result()["complete"]
            except Exception:  # pragma: no cover - extract_apk already catches per stage
                log.exception("%s: extract failed", sha[:8])
                ok = False
            counts["complete" if ok else "incomplete"] += 1
            log.info("[%d/%d] %s %s", i, len(todo), sha[:12], "complete" if ok else "INCOMPLETE")
    return counts


def lookup(run: RunPaths, signature: str, apk_sha: str | None = None) -> list[dict[str, Any]]:
    """Find a Soot signature in the run's methods.jsonl files."""
    roots = [run.apk(apk_sha).root] if apk_sha else sorted(p for p in run.root.iterdir() if p.is_dir()
                                                              and len(p.name) == 64)
    hits = []
    for root in roots:
        mfile = root / "artifacts" / "methods.jsonl"
        if not mfile.is_file():
            continue
        for m in store.read_jsonl(mfile, "method"):
            if m["signature"] == signature:
                hits.append({"apk_sha256": root.name, **m})
    return hits
