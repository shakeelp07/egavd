"""Reachability graph edges: calls, instantiation, lifecycle, explicit/implicit ICC (M4)."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from egavd.reachability.manifest_resolver import ResolvedComponent

ICC_SENDERS = re.compile(
    r"\b(startActivity|startActivityForResult|startService|bindService|sendBroadcast|"
    r"sendOrderedBroadcast|startForegroundService)\("
)
CLASS_REF = re.compile(r"\b([A-Za-z_][\w.$]*)\.class\b")
QUOTED = re.compile(r'"([A-Za-z_][\w$]*(?:\.[A-Za-z_][\w$]*)+)"')
GUARD_APIS = (
    "checkCallingPermission",
    "checkCallingOrSelfPermission",
    "enforceCallingPermission",
    "enforceCallingOrSelfPermission",
    "checkPermission",
    "enforcePermission",
    "getCallingPackage",
    "getCallingActivity",
    "checkSignatures",
    "getCallingUid",
)


def owner(sig: str) -> str:
    return sig[1:].split(":", 1)[0]


def top_class(cls: str) -> str:
    return cls.split("$", 1)[0]


def method_name(sig: str) -> str:
    return sig.split(" ")[-1].split("(", 1)[0]


@dataclass
class Graph:
    edges: dict[str, list[tuple[str, str, str | None]]] = field(default_factory=lambda: defaultdict(list))
    incoming: dict[str, int] = field(default_factory=lambda: defaultdict(int))

    def add(self, a: str, b: str, kind: str, site: str | None = None) -> None:
        if a == b:
            return
        self.edges[a].append((b, kind, site))
        self.incoming[b] += 1

    def finalize(self) -> None:
        for k in self.edges:
            self.edges[k] = sorted(set(self.edges[k]), key=lambda e: (e[0], e[1], e[2] or ""))


def build_graph(
    methods: list[dict[str, Any]],
    callgraph: dict[str, Any],
    components: list[ResolvedComponent],
    strings: Iterable[dict[str, Any]],
    sources: Path | None,
    actions_of: dict[str, list[str]],
) -> Graph:
    """Edges for BFS. ``actions_of`` maps component -> intent-filter actions (implicit ICC)."""
    g = Graph()
    defined = {m["signature"] for m in methods}
    by_class: dict[str, list[str]] = defaultdict(list)
    for sig in sorted(defined):
        by_class[owner(sig)].append(sig)
    comp_names = {c.name for c in components}
    simple_to_comp: dict[str, list[str]] = defaultdict(list)
    for name in comp_names:
        simple_to_comp[name.rsplit(".", 1)[-1]].append(name)

    # lifecycle: component node -> methods of its class and nested classes
    for name in sorted(comp_names):
        for cls, sigs in by_class.items():
            if top_class(cls) == name:
                for s in sigs:
                    g.add(f"component:{name}", s, "lifecycle")
    # declared calls + instantiation edges
    for caller, callee in callgraph.get("edges", []):
        if callee in defined:
            g.add(caller, callee, "call", callee)
        if method_name(callee) == "<init>" and owner(callee) in by_class and caller in defined:
            for s in by_class[owner(callee)]:
                g.add(caller, s, "call", callee)
    # explicit ICC from JADX bodies; implicit ICC from string constants
    str_by_method: dict[str, set[str]] = defaultdict(set)
    for sref in strings:
        str_by_method[sref["method_sig"]].add(sref["value"])
    action_to_comp: dict[str, list[str]] = defaultdict(list)
    for comp, acts in actions_of.items():
        for a in acts:
            action_to_comp[a].append(comp)
    file_cache: dict[str, list[str]] = {}
    for m in methods:
        if not (m.get("file") and m.get("start_line") and sources is not None):
            continue
        rel = m["file"]
        if rel not in file_cache:
            try:
                file_cache[rel] = (sources / rel).read_text(encoding="utf-8", errors="replace").split("\n")
            except OSError:
                file_cache[rel] = []
        body = "\n".join(file_cache[rel][m["start_line"] - 1 : m["end_line"]])
        if not ICC_SENDERS.search(body):
            continue
        targets: set[str] = set()
        for ref in CLASS_REF.findall(body) + QUOTED.findall(body):
            if ref in comp_names:
                targets.add(ref)
            else:
                targets.update(simple_to_comp.get(ref.rsplit(".", 1)[-1], []))
        for t in sorted(targets):
            g.add(m["signature"], f"component:{t}", "icc_explicit", m["signature"])
        for value in sorted(str_by_method.get(m["signature"], ())):
            for t in action_to_comp.get(value, []):
                g.add(m["signature"], f"component:{t}", "icc_implicit", value)
    g.finalize()
    return g


def guards_in(method: str, callgraph_out: dict[str, list[str]]) -> list[dict[str, str]]:
    out = []
    for callee in callgraph_out.get(method, []):
        name = method_name(callee)
        if name in GUARD_APIS:
            out.append({"method": method, "statement": callee, "kind": name})
    return out


def dynamic_receivers(
    methods: list[dict[str, Any]],
    callgraph: dict[str, Any],
    manifest_components: set[str],
    target_sdk: int | None,
) -> tuple[list[str], bool]:
    """(receiver classes not in the manifest, exported?) per DECISIONS.md."""
    classes = sorted(
        {
            owner(m["signature"])
            for m in methods
            if method_name(m["signature"]) == "onReceive"
            and top_class(owner(m["signature"])) not in manifest_components
            and owner(m["signature"]) not in manifest_components
            and not owner(m["signature"]).startswith(("android.", "androidx."))
        }
    )
    two_arg = any(
        method_name(callee) == "registerReceiver"
        and callee.endswith("(android.content.BroadcastReceiver,android.content.IntentFilter)>")
        for _c, callee in callgraph.get("edges", [])
    )
    exported = two_arg and (target_sdk or 1) < 34
    return classes, exported
