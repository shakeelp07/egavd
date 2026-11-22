"""Semgrep wrapper: run rules/semgrep on the app's JADX sources and save the raw JSON (M3)."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from egavd.config import SemgrepCfg
from egavd.extract.proc import TAIL_CHARS, ToolRun, run_tool
from egavd.store import REPO_ROOT, ApkPaths

log = logging.getLogger(__name__)
SKIP_TOP = frozenset({"androidx", "kotlin", "kotlinx", "java", "javax", "dalvik", "junit"})
SKIP_SUB = {
    "android": frozenset({"support", "arch"}),
    "com": frozenset({"google"}),
    "org": frozenset({"apache", "json", "xmlpull", "intellij", "jetbrains", "w3c", "xml"}),
}


def app_targets(sources: Path) -> list[Path]:
    """Directories/files under the JADX sources that are app code (library roots skipped)."""
    out: list[Path] = []
    for top in sorted(sources.iterdir(), key=lambda p: p.name):
        if top.name in SKIP_TOP:
            continue
        if top.is_dir() and top.name in SKIP_SUB:
            subs = sorted(top.iterdir(), key=lambda p: p.name)
            out += [p for p in subs if p.name not in SKIP_SUB[top.name]]
        else:
            out.append(top)
    return out


def semgrep_cmd(rules_dir: Path, out_json: Path, targets: list[Path]) -> list[str]:
    return [
        "semgrep",
        "scan",
        "--config",
        str(rules_dir),
        "--json",
        "--output",
        str(out_json),
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        "--timeout",
        "30",
        "--jobs",
        "2",
        "--quiet",
        *[str(t) for t in targets],
    ]


def _source_lines(sources: Path, rel: str, start: int, end: int) -> str:
    """Matched code read from the JADX file (semgrep OSS redacts `extra.lines` as "requires login")."""
    try:
        lines = (sources / rel).read_text(encoding="utf-8", errors="replace").split("\n")
    except OSError:
        return ""
    return "\n".join(lines[start - 1 : end]).strip()


def parse_results(data: dict[str, Any], sources: Path) -> list[dict[str, Any]]:
    """Semgrep JSON -> [{rule_id, class_id, cwe, file, line, end_line, code}], paths relative to sources."""
    out = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {})
        path = Path(r["path"])
        try:
            rel = path.resolve().relative_to(sources).as_posix()
        except ValueError:
            posix = (
                path.as_posix()
            )  # e.g. produced inside the container: /runs/<run>/<sha>/artifacts/sources/...
            marker = "/artifacts/sources/"
            rel = posix.split(marker, 1)[1] if marker in posix else posix
        out.append(
            {
                "rule_id": str(r.get("check_id", "")).rsplit(".", 1)[-1],
                "class_id": meta.get("class_id"),
                "cwe": meta.get("cwe"),
                "file": rel,
                "line": r["start"]["line"],
                "end_line": r["end"]["line"],
                "code": _source_lines(sources, rel, r["start"]["line"], r["end"]["line"])
                or extra.get("lines", ""),
            }
        )
    out.sort(key=lambda x: (x["file"], x["line"], x["rule_id"]))
    return out


@dataclass(frozen=True)
class SemgrepResult:
    run: ToolRun
    findings: int

    @property
    def usable(self) -> bool:
        return self.run.ok

    def to_status(self) -> dict[str, object]:
        return {**self.run.to_status(), "findings": self.findings, "usable": self.usable}


def run_semgrep(paths: ApkPaths, cfg: SemgrepCfg) -> SemgrepResult:
    """Write analysis/semgrep.json (raw tool output; candidates.py parses it). Never raises."""
    paths.analysis.mkdir(parents=True, exist_ok=True)
    raw = paths.analysis / "semgrep.json"
    raw.unlink(missing_ok=True)
    rules = Path(cfg.rules_dir)
    rules = rules if rules.is_absolute() else REPO_ROOT / rules
    targets = app_targets(paths.sources) if paths.sources.is_dir() else []
    if not targets:
        raw.write_text('{"results": []}', encoding="utf-8")
        return SemgrepResult(ToolRun("semgrep", [], 0, 0.0, False, "no app sources"), 0)
    run = run_tool("semgrep", semgrep_cmd(rules, raw, targets), cfg.timeout_s)
    if run.exit_code == 1 and not run.timed_out and raw.is_file():
        run = replace(run, exit_code=0)  # exit 1 = findings present; the scan completed
    if not run.ok:
        return SemgrepResult(run, 0)
    try:
        findings = parse_results(json.loads(raw.read_text(encoding="utf-8")), paths.sources.resolve())
    except (OSError, ValueError, KeyError) as exc:
        return SemgrepResult(replace(run, post_error=str(exc)[-TAIL_CHARS:]), 0)
    return SemgrepResult(run, len(findings))
