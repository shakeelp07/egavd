"""Merge FlowDroid, Semgrep and manifest findings into candidates.jsonl with stable IDs (M3)."""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Iterable, Mapping
from typing import Any

from egavd import store
from egavd.analysis.flowdroid import Categories, load_categories
from egavd.analysis.manifest_rules import component_of
from egavd.analysis.semgrep import parse_results
from egavd.store import ApkPaths


class MethodLocator:
    """Line -> innermost method (smallest span) per JADX file, from methods.jsonl."""

    def __init__(self, methods: Iterable[dict[str, Any]]):
        self._by_file: dict[str, list[tuple[int, int, str]]] = defaultdict(list)
        for m in methods:
            if m.get("file") and m.get("start_line") and m.get("end_line"):
                self._by_file[m["file"]].append((m["start_line"], m["end_line"], m["signature"]))
        for spans in self._by_file.values():
            spans.sort(key=lambda s: (s[1] - s[0], s[0], s[2]))

    def method_at(self, file: str, line: int) -> str | None:
        """Smallest span containing ``line``: the innermost method (implicit <init>/<clinit> class spans
        only win for field initialisers, which is where that code lives)."""
        for start, end, sig in self._by_file.get(file, []):
            if start <= line <= end:
                return sig
        return None


def flowdroid_candidates(
    fd: Mapping[str, Any], cats: Categories, components: set[str]
) -> list[dict[str, Any]]:
    out = []
    for p in fd.get("paths", []):
        for class_id in cats.classes_for(p["source_api"], p["sink_api"]):
            src_cat = "/".join(sorted(cats.sources.get(p["source_api"], ())))
            sink_cat = "/".join(sorted(cats.sinks.get(p["sink_api"], ())))
            out.append(
                {
                    "class_id": class_id,
                    "producer": "flowdroid",
                    "rule_id": f"{src_cat}->{sink_cat}",
                    "sink_method": p["sink_method"],
                    "sink_statement": p["sink_statement"],
                    "source_statement": p["source_statement"],
                    "taint_path": [{"method": s["method"], "statement": s["statement"]} for s in p["steps"]],
                    "component": component_of(p["sink_method"], components),
                    "manifest_xml_path": None,
                    "raw": p,
                }
            )
    return out


def semgrep_candidates(
    findings: Iterable[dict[str, Any]], locator: MethodLocator, components: set[str]
) -> list[dict[str, Any]]:
    out = []
    for f in findings:
        if not f.get("class_id"):
            continue
        sig = locator.method_at(f["file"], f["line"])
        comp = component_of(sig, components) if sig else None
        out.append(
            {
                "class_id": f["class_id"],
                "producer": "semgrep",
                "rule_id": f["rule_id"],
                "sink_method": sig,
                "sink_statement": (f.get("code") or "").strip()[:500],
                "source_statement": None,
                "taint_path": [],
                "component": comp,
                "manifest_xml_path": None,
                "raw": f,
            }
        )
    return out


def manifest_candidates(findings: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "class_id": f["class_id"],
            "producer": "manifest_rules",
            "rule_id": f["rule_id"],
            "sink_method": None,
            "sink_statement": None,
            "source_statement": None,
            "taint_path": [],
            "component": f.get("component"),
            "manifest_xml_path": f["xml_path"],
            "raw": f,
        }
        for f in findings
        if f.get("class_id")
    ]


def _key(c: Mapping[str, Any]) -> tuple[str, ...]:
    return (
        c["class_id"],
        c["producer"],
        c.get("rule_id") or "",
        c.get("sink_method") or "",
        c.get("component") or "",
        c.get("sink_statement") or "",
        c.get("source_statement") or "",
    )


def assign_ids(sha: str, cands: list[dict[str, Any]], classes: Iterable[str]) -> list[dict[str, Any]]:
    """Keep configured classes, drop exact duplicates, sort deterministically, number C-<sha8>-<n>."""
    allowed = set(classes)
    uniq: dict[tuple[str, ...], dict[str, Any]] = {}
    for c in cands:
        if c["class_id"] in allowed:
            uniq.setdefault(_key(c), c)
    out = []
    for n, k in enumerate(sorted(uniq), 1):
        out.append({"candidate_id": f"C-{sha[:8]}-{n}", "apk_sha256": sha, **uniq[k]})
    return out


def build_candidates(
    paths: ApkPaths, sha: str, classes: Iterable[str], cats: Categories | None = None
) -> int:
    """Read the analysis outputs present for this APK and write candidates.jsonl. Returns the count."""
    cats = cats or load_categories()
    components: set[str] = set()
    if paths.manifest_json.is_file():
        components = {c["name"] for c in store.read_json(paths.manifest_json, "manifest")["components"]}
    cands: list[dict[str, Any]] = []
    fd = paths.analysis / "flowdroid_paths.json"
    if fd.is_file():
        cands += flowdroid_candidates(store.read_json(fd, "flowdroid_paths"), cats, components)
    sg = paths.analysis / "semgrep.json"
    if sg.is_file() and paths.methods.is_file():
        findings = parse_results(json.loads(sg.read_text(encoding="utf-8")), paths.sources.resolve())
        cands += semgrep_candidates(
            findings, MethodLocator(store.read_jsonl(paths.methods, "method")), components
        )
    mf = paths.analysis / "manifest_findings.json"
    if mf.is_file():
        cands += manifest_candidates(store.read_json(mf, "manifest_findings")["findings"])
    final = assign_ids(sha, cands, classes)
    return store.write_jsonl(paths.candidates, final, "candidate")
