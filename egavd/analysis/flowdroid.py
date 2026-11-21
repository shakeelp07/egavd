"""FlowDroid wrapper: run with categorised sources/sinks, parse the XML into flowdroid_paths.json (M3)."""

from __future__ import annotations

import logging
import os
import shutil
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import yaml
from lxml import etree

from egavd import store
from egavd.config import FlowDroidCfg
from egavd.extract.proc import TAIL_CHARS, ToolRun, run_tool
from egavd.store import REPO_ROOT, ApkPaths

log = logging.getLogger(__name__)
CATEGORIES = REPO_ROOT / "rules" / "flowdroid" / "categories.yaml"


@dataclass(frozen=True)
class Categories:
    sources: dict[str, frozenset[str]]  # API signature -> source categories
    sinks: dict[str, frozenset[str]]
    flows: dict[tuple[str, str], str] = field(default_factory=dict)  # (source cat, sink cat) -> class_id

    def classes_for(self, source_api: str, sink_api: str) -> list[str]:
        out = {
            self.flows[(sc, kc)]
            for sc in self.sources.get(source_api, ())
            for kc in self.sinks.get(sink_api, ())
            if (sc, kc) in self.flows
        }
        return sorted(out)


def load_categories(path: Path = CATEGORIES) -> Categories:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    src: dict[str, set[str]] = {}
    snk: dict[str, set[str]] = {}
    for cat, sigs in data["sources"].items():
        for s in sigs:
            src.setdefault(s, set()).add(cat)
    for cat, sigs in data["sinks"].items():
        for s in sigs:
            snk.setdefault(s, set()).add(cat)
    flows = {(f["source"], f["sink"]): f["class_id"] for f in data["flows"]}
    return Categories(
        {k: frozenset(v) for k, v in src.items()}, {k: frozenset(v) for k, v in snk.items()}, flows
    )


def render_sources_sinks(cats: Categories) -> str:
    lines = ["% GENERATED from rules/flowdroid/categories.yaml by scripts/gen_sources_sinks.py - do not edit"]
    lines += [f"{s} -> _SOURCE_" for s in sorted(cats.sources)]
    lines += [f"{s} -> _SINK_" for s in sorted(cats.sinks)]
    return "\n".join(lines) + "\n"


def flowdroid_cmd(apk: Path, out_xml: Path, cfg: FlowDroidCfg, sources_sinks: Path) -> list[str]:
    jar = os.environ.get("FLOWDROID_JAR", "/opt/flowdroid/soot-infoflow-cmd-jar-with-dependencies.jar")
    platforms = os.environ.get("ANDROID_PLATFORMS", "/opt/android-platforms")
    return [
        "java",
        f"-Xmx{cfg.java_xmx}",
        "-jar",
        jar,
        "-a",
        str(apk),
        "-p",
        platforms,
        "-s",
        str(sources_sinks),
        "-o",
        str(out_xml),
        "-dt",
        str(cfg.dataflow_timeout_s),
        "-ct",
        "120",
        "-rt",
        "120",
        "-cp",
        "-ol",
        "-mt",
        "2",
    ]


def _int(v: str | None) -> int | None:
    try:
        return int(v) if v is not None and int(v) > 0 else None
    except ValueError:
        return None


def parse_results(xml_bytes: bytes) -> dict[str, Any]:
    """FlowDroid DataFlowResults XML -> flowdroid_paths record (one path per sink/source pair)."""
    root = etree.fromstring(
        xml_bytes, parser=etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=True)
    )
    paths: list[dict[str, Any]] = []
    for res in root.iter("Result"):
        sink = res.find("Sink")
        if sink is None:
            continue
        for src in res.iter("Source"):
            steps = [
                {"method": pe.get("Method") or "", "statement": pe.get("Statement") or ""}
                for pe in src.iter("PathElement")
            ]
            paths.append(
                {
                    "sink_method": sink.get("Method") or "",
                    "sink_statement": sink.get("Statement") or "",
                    "sink_api": sink.get("MethodSourceSinkDefinition") or "",
                    "sink_line": _int(sink.get("LineNumber")),
                    "source_method": src.get("Method") or "",
                    "source_statement": src.get("Statement") or "",
                    "source_api": src.get("MethodSourceSinkDefinition") or "",
                    "source_line": _int(src.get("LineNumber")),
                    "steps": steps,
                }
            )
    paths.sort(
        key=lambda p: (p["sink_method"], p["sink_statement"], p["source_method"], p["source_statement"])
    )
    unique = [p for i, p in enumerate(paths) if i == 0 or p != paths[i - 1]]
    return {"termination_state": root.get("TerminationState") or "unknown", "paths": unique}


@dataclass(frozen=True)
class FlowDroidResult:
    run: ToolRun
    termination_state: str
    paths: int

    @property
    def usable(self) -> bool:
        return self.run.ok

    def to_status(self) -> dict[str, object]:
        return {
            **self.run.to_status(),
            "termination_state": self.termination_state,
            "paths": self.paths,
            "usable": self.usable,
        }


def run_flowdroid(
    apk: Path, paths: ApkPaths, cfg: FlowDroidCfg, cats: Categories | None = None
) -> FlowDroidResult:
    """Run FlowDroid on ``apk``; write analysis/flowdroid.xml + flowdroid_paths.json. Never raises."""
    cats = cats or load_categories()
    work = paths.root / ".work" / "flowdroid"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    ss = Path(cfg.sources_sinks)
    ss = ss if ss.is_absolute() else REPO_ROOT / ss
    if not ss.is_file():  # fall back to rendering the categories (same content as the generated file)
        ss = work / "sources_sinks.txt"
        ss.write_text(render_sources_sinks(cats), encoding="utf-8")
    paths.analysis.mkdir(parents=True, exist_ok=True)
    xml = paths.analysis / "flowdroid.xml"
    xml.unlink(missing_ok=True)
    run = run_tool("flowdroid", flowdroid_cmd(apk, xml, cfg, ss), cfg.timeout_s)
    try:
        if not run.ok:
            return FlowDroidResult(run, "process_failed" if not run.timed_out else "process_timeout", 0)
        try:
            rec: dict[str, Any] = (
                parse_results(xml.read_bytes())
                if xml.is_file()
                else {"termination_state": "NoResults", "paths": []}
            )
            store.write_json(paths.analysis / "flowdroid_paths.json", rec, "flowdroid_paths")
        except (OSError, ValueError, SyntaxError) as exc:
            return FlowDroidResult(replace(run, post_error=str(exc)[-TAIL_CHARS:]), "parse_failed", 0)
        return FlowDroidResult(run, str(rec["termination_state"]), len(rec["paths"]))
    finally:
        shutil.rmtree(work, ignore_errors=True)
