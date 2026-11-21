"""Method index, string constants and declared call graph (M2).

Writes ``artifacts/methods.jsonl``, ``strings.jsonl`` and ``callgraph.json``. The androguard part runs as a
worker subprocess (``python -m egavd.extract.androguard_index <apk> <out.json>``) so it has a hard timeout;
the parent maps the worker's facts onto the JADX sources with ``extract/sigmap.py``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from egavd import store
from egavd.extract.jadx import FLAG_MARKERS
from egavd.extract.proc import TAIL_CHARS, ToolRun, run_tool
from egavd.extract.sigmap import SigMap
from egavd.extract.soot import soot_signature
from egavd.store import ApkPaths

log = logging.getLogger(__name__)
LIFECYCLE = frozenset({"onCreate", "onStart", "onResume", "onStartCommand", "onBind", "onReceive",
                       "onHandleIntent", "onNewIntent", "onActivityResult", "query", "insert", "update",
                       "delete", "call", "openFile"})


# --- worker (inside the subprocess) ----------------------------------------------------------------


def translated_to_soot(kind: str) -> str | None:
    """``Lcom/a/B;->name(I Ljava/lang/String;)V`` -> ``<com.a.B: void name(int,java.lang.String)>``."""
    if "->" not in kind or "(" not in kind:
        return None
    cls, rest = kind.split("->", 1)
    name, desc = rest.split("(", 1)
    try:
        return soot_signature(cls, name, "(" + desc)
    except ValueError:
        return None


def dex_facts(apk: Path) -> dict[str, Any]:  # pragma: no cover - needs androguard + a real APK (Docker)
    from loguru import logger as _loguru

    _loguru.disable("androguard")
    from androguard.core.apk import APK
    from androguard.core.dex import DEX

    methods: dict[str, dict[str, Any]] = {}
    for raw in APK(str(apk)).get_all_dex():
        for cls in DEX(raw).get_classes():
            cname = cls.get_name()
            for m in cls.get_methods():
                sig = soot_signature(cname, m.get_name(), m.get_descriptor())
                calls: set[str] = set()
                strings: list[str] = []
                if m.get_code() is not None:
                    for ins in m.get_instructions():
                        op = ins.get_name()
                        if op.startswith("invoke"):
                            callee = translated_to_soot(ins.get_translated_kind())
                            if callee:
                                calls.add(callee)
                        elif op.startswith("const-string"):
                            strings.append(ins.get_raw_string())
                methods.setdefault(sig, {"access": m.get_access_flags(), "calls": sorted(calls),
                                         "strings": strings})
    return {"methods": methods}


def _worker(argv: list[str]) -> int:  # pragma: no cover - exercised by the integration test
    apk, out = Path(argv[0]), Path(argv[1])
    out.write_text(json.dumps(dex_facts(apk), sort_keys=True), encoding="utf-8")
    return 0


# --- parent ---------------------------------------------------------------------------------------


def java_escape(value: str) -> str:
    out = value.replace("\\", "\\\\").replace('"', '\\"')
    return out.replace("\n", "\\n").replace("\t", "\\t").replace("\r", "\\r")


@dataclass(frozen=True)
class IndexResult:
    run: ToolRun
    methods: int
    mapped: int
    decompiled_ok: int

    @property
    def usable(self) -> bool:
        return self.run.ok and self.methods > 0

    def to_status(self) -> dict[str, object]:
        return {**self.run.to_status(), "methods": self.methods, "mapped": self.mapped,
                "decompiled_ok": self.decompiled_ok, "usable": self.usable}


def build_artifacts(facts: dict[str, Any], paths: ApkPaths, components: set[str]) -> tuple[int, int, int]:
    """Write methods.jsonl / strings.jsonl / callgraph.json from worker facts + JADX sources."""
    sources = paths.sources
    sigmap = SigMap.from_sources(sources) if sources.is_dir() else SigMap({})
    file_cache: dict[str, list[str]] = {}

    def lines_of(rel: str) -> list[str]:
        if rel not in file_cache:
            file_cache[rel] = (sources / rel).read_text(encoding="utf-8", errors="replace").split("\n")
        return file_cache[rel]

    methods_out: list[dict[str, Any]] = []
    strings_out: list[dict[str, Any]] = []
    nodes: set[str] = set()
    edges: set[tuple[str, str]] = set()
    mapped = ok = 0
    for sig in sorted(facts["methods"]):
        info = facts["methods"][sig]
        cls = sig[1:].split(":", 1)[0]
        name = sig.split(" ")[-1].split("(", 1)[0]
        loc = sigmap.lookup(sig)
        body: list[str] = []
        if loc is not None:
            body = lines_of(loc.file)[loc.start_line - 1:loc.end_line]
            mapped += 1
        good = loc is not None and not any(mk in ln for ln in body for mk in FLAG_MARKERS)
        ok += good
        methods_out.append({
            "signature": sig, "class_name": cls, "file": loc.file if loc else None,
            "start_line": loc.start_line if loc else None, "end_line": loc.end_line if loc else None,
            "body_sha256": hashlib.sha256("\n".join(body).encode()).hexdigest() if loc else None,
            "decompiled_ok": good, "is_lifecycle": cls in components and name in LIFECYCLE,
        })
        nodes.add(sig)
        for callee in info["calls"]:
            nodes.add(callee)
            edges.add((sig, callee))
        for value in sorted(set(info["strings"])):
            line = None
            if loc is not None:
                lit = f'"{java_escape(value)}"'
                line = next((loc.start_line + i for i, ln in enumerate(body) if lit in ln), None)
            strings_out.append({"value": value, "method_sig": sig, "file": loc.file if loc else None,
                                "line": line})
    store.write_jsonl(paths.methods, methods_out, "method")
    store.write_jsonl(paths.strings, strings_out, "string_ref")
    store.write_json(paths.callgraph, {"nodes": sorted(nodes), "edges": [list(e) for e in sorted(edges)]},
                     "callgraph")
    return len(methods_out), mapped, ok


def manifest_components(paths: ApkPaths) -> set[str]:
    if not paths.manifest_json.is_file():
        return set()
    return {c["name"] for c in store.read_json(paths.manifest_json, "manifest")["components"]}


def build_index(apk: Path, paths: ApkPaths, timeout_s: float) -> IndexResult:
    """Run the worker under a timeout, then write the index artifacts. Never raises for tool failures."""
    work = paths.root / ".work" / "androguard"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    out = work / "facts.json"
    run = run_tool("androguard", [sys.executable, "-m", "egavd.extract.androguard_index", str(apk), str(out)],
                   timeout_s)
    try:
        if not run.ok:
            return IndexResult(run, 0, 0, 0)
        try:
            facts = json.loads(out.read_text(encoding="utf-8"))
            n, mapped, ok = build_artifacts(facts, paths, manifest_components(paths))
        except (OSError, ValueError, KeyError) as exc:
            log.error("%s: index post-processing failed: %s", apk.name, exc)
            return IndexResult(replace(run, post_error=str(exc)[-TAIL_CHARS:]), 0, 0, 0)
        log.info("%s: %d methods, %d mapped to JADX sources, %d decompiled cleanly", apk.name, n, mapped, ok)
        return IndexResult(run, n, mapped, ok)
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(_worker(sys.argv[1:]))
