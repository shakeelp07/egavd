"""Draft DroidBench labels from the apps' own annotations (``@number_of_leaks``, ``// sink, leak`` comments).

DroidBench apps have no secure twins. Each leaking app gets one label per (class, enclosing method) of a
commented sink line whose sink API belongs to a configured class; ``log`` sinks map to ``log_leak``.
Sinks of categories without a class (e.g. SMS) are counted in the report but not labelled. Apps whose
marked sinks don't add up to ``@number_of_leaks`` are flagged in the note for the reviewer.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from egavd.dataset.ingest import ApkRecord
from egavd.dataset.javasrc import blank_comments_and_literals, locate, scan_scopes
from egavd.dataset.prefill import (
    ApkView,
    Draft,
    PrefillResult,
    finalize,
    java_files,
    named_class,
    resolve_method,
    resolve_method_by_package,
)

SINK_CALLS: dict[str, re.Pattern[str]] = {
    "log": re.compile(r"\bLog\.(?:v|d|i|w|e|wtf)\s*\("),
    "sms": re.compile(r"\.send(?:Text|MultipartText|Data)Message\s*\("),
    "network": re.compile(r"\.(?:openConnection|connect|getOutputStream)\s*\(|\bnew\s+(?:Socket|URL)\s*\("),
    "file": re.compile(r"\.write\s*\(|\bFileOutputStream\s*\("),
    "icc": re.compile(r"\b(?:startActivity|startService|sendBroadcast|setResult|putExtra)\s*\("),
}
CATEGORY_CLASS: dict[str, tuple[str, list[str]]] = {
    "log": ("log_leak", ["CWE-532"]),
    "sms": ("data_leak", ["CWE-359"]),
    "network": ("data_leak", ["CWE-359"]),
    "file": ("data_leak", ["CWE-359"]),
}
_LEAKS = re.compile(r"@number_of_leaks\s+(\d+)")
_DESC = re.compile(r"@description\s+(.*?)(?=\n\s*\*\s*@|\*/)", re.S)


@dataclass(frozen=True)
class SinkLine:
    file: str  # raw-relative
    line: int
    category: str
    marker: str  # leak | possible | unmarked
    text: str


def _marker(comment: str) -> str:
    c = comment.lower()
    if "no leak" in c or "no sink" in c or "not a sink" in c:
        return "noleak"
    if "possible" in c or "potential" in c:
        return "possible"
    return "leak" if "leak" in c else "unmarked"


def project_dir(raw_dir: Path, apk: ApkRecord) -> Path:
    parts = Path(apk.raw_path).parts  # DroidBench/apk/<Cat>[/<Set>]/<Name>.apk
    return raw_dir.joinpath(parts[0], "projects", *parts[2:-1], Path(parts[-1]).stem)


def app_header(files: list[Path]) -> tuple[int | None, str]:
    for f in files:
        text = f.read_text(encoding="utf-8", errors="replace")
        m = _LEAKS.search(text)
        if m:
            d = _DESC.search(text)
            desc = " ".join(re.sub(r"^\s*\*", "", ln) for ln in d.group(1).splitlines()) if d else ""
            return int(m.group(1)), " ".join(desc.split())
    return None, ""


def sink_lines(raw_dir: Path, f: Path) -> list[SinkLine]:
    src = f.read_text(encoding="utf-8", errors="replace")
    code_only = blank_comments_and_literals(src).splitlines()
    lines = src.splitlines()
    out: list[SinkLine] = []
    for i, line in enumerate(lines):
        cpos = line.find("//")
        if cpos < 0 or "sink" not in line[cpos:].lower():
            continue
        marker = _marker(line[cpos:])
        if marker == "noleak":
            continue
        window = " ".join(code_only[max(0, i - 2):i + 1])  # a call may start a line or two earlier
        cat = next((c for c, rx in SINK_CALLS.items() if rx.search(code_only[i])), None)
        cat = cat or next((c for c, rx in SINK_CALLS.items() if rx.search(window)), None)
        if cat is not None:
            out.append(SinkLine(f.relative_to(raw_dir).as_posix(), i + 1, cat, marker, line.strip()))
    return out


def iccbench_project_dir(raw_dir: Path, apk: ApkRecord) -> Path:
    parts = Path(apk.raw_path).parts  # ICC-Bench/apks/<Cat>/<name>.apk ; source in ICC-Bench/<name>/
    return raw_dir.joinpath(parts[0], Path(parts[-1]).stem)


def prefill_droidbench(raw_dir: Path, index: Iterable[ApkRecord],
                       view_loader: Callable[[ApkRecord], ApkView]) -> tuple[PrefillResult, Counter[str]]:
    """Returns the drafts and a count of leak sinks per category (to show what has no class yet)."""
    return prefill_annotated(raw_dir, index, view_loader, "droidbench", "DroidBench/apk", project_dir)


def prefill_iccbench(raw_dir: Path, index: Iterable[ApkRecord],
                     view_loader: Callable[[ApkRecord], ApkView]) -> tuple[PrefillResult, Counter[str]]:
    """ICC-Bench uses the same @number_of_leaks / // sink annotations as DroidBench."""
    return prefill_annotated(raw_dir, index, view_loader, "iccbench", "ICC-Bench/apks", iccbench_project_dir)


def prefill_annotated(raw_dir: Path, index: Iterable[ApkRecord], view_loader: Callable[[ApkRecord], ApkView],
                      source: str, apk_root: str, proj: Callable[[Path, ApkRecord], Path],
                      ) -> tuple[PrefillResult, Counter[str]]:
    res = PrefillResult()
    cache: dict[str, ApkView] = {}
    categories: Counter[str] = Counter()
    drafts: list[tuple[str, Draft]] = []
    summaries: dict[str, str] = {}
    for apk in sorted((r for r in index if r.source == source), key=lambda r: r.raw_path):
        bench = Path(apk.raw_path).relative_to(apk_root).with_suffix("").as_posix()
        if not apk.has_source:
            res.misses.append(f"{bench}: no source project")
            continue
        pdir = proj(raw_dir, apk)
        files = java_files(pdir, None)
        n_leaks, desc = app_header(files)
        summaries[bench] = desc
        if not n_leaks:
            continue  # leak-free app (n=0) or no annotation
        sinks = [s for f in files for s in sink_lines(raw_dir, f)]
        categories.update(s.category for s in sinks)
        flag = f"@number_of_leaks={n_leaks}, commented sinks={len(sinks)}"
        if len(sinks) != n_leaks:
            flag += " (mismatch: reviewer must decide which sinks leak)"
        labelled = [s for s in sinks if s.category in CATEGORY_CLASS]
        if not labelled:
            continue
        if apk.sha256 not in cache:
            cache[apk.sha256] = view_loader(apk)
        view = cache[apk.sha256]
        seen: set[tuple[str, str]] = set()
        for s in labelled:
            src = (raw_dir / s.file).read_text(encoding="utf-8", errors="replace")
            offset = sum(len(x) + 1 for x in src.split("\n")[:s.line - 1])
            loc = locate(src, offset + len(src.split("\n")[s.line - 1]) // 2, scan_scopes(src))
            class_id, cwe = CATEGORY_CLASS[s.category]
            if loc is None or loc.method is None:
                res.misses.append(f"{bench}: sink at {s.file}:{s.line} is outside a method")
                continue
            sigs = resolve_method(loc, view)
            note = f"marker={s.marker}; {flag}"
            if not sigs and (sigs := resolve_method_by_package(loc, view)):
                note += f"; APK class differs from source class {named_class(loc)}"
            if not sigs:
                res.misses.append(f"{bench}: {loc.method} in {named_class(loc)} not in dex "
                                  f"({s.file}:{s.line})")
            for sig in sigs:
                if (class_id, sig) in seen:
                    continue
                seen.add((class_id, sig))
                drafts.append((bench, Draft(apk, class_id, cwe, sig, None, f"{s.file}:{s.line}", s.text,
                                            s.file, s.line, loc.span, None, note)))
    return finalize(res, drafts, cache, lambda b: summaries.get(b, "")), categories
