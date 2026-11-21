"""Assign a reachability tier to every candidate; write reachability.jsonl (M4, REACHABILITY.md §6)."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any

from egavd import store
from egavd.models import Manifest
from egavd.reachability.icc import Graph, build_graph, dynamic_receivers, guards_in, owner, top_class
from egavd.reachability.manifest_resolver import ResolvedComponent, resolve_manifest
from egavd.store import ApkPaths

BARRIER_RANK = {"none": 0, "normal": 1, "unknown_external": 1, "user_grant_required": 2, "signature": 3}


@dataclass(frozen=True)
class Entry:
    node: str
    component: str
    kind: str  # manifest | dynamic_receiver | deep_link
    barrier: str
    xml_path: str | None
    permission: str | None


def bfs(g: Graph, start: str, max_depth: int) -> dict[str, tuple[str, str, str | None]]:
    """Shortest-path parents from ``start`` (node -> (parent, edge kind, call site))."""
    parent: dict[str, tuple[str, str, str | None]] = {}
    depth = {start: 0}
    q = deque([start])
    while q:
        n = q.popleft()
        if depth[n] >= max_depth:
            continue
        for m, kind, site in g.edges.get(n, ()):
            if m not in depth:
                depth[m] = depth[n] + 1
                parent[m] = (n, kind, site)
                q.append(m)
    return parent


def path_to(parent: dict[str, tuple[str, str, str | None]], start: str, target: str) -> list[dict[str, Any]]:
    edges = []
    n = target
    while n != start:
        p, kind, site = parent[n]
        edges.append({"from": p, "to": n, "edge": kind, "call_site": site})
        n = p
    return list(reversed(edges))


def entries_for(resolved: list[ResolvedComponent], dyn: list[str], dyn_exported: bool) -> list[Entry]:
    out = [
        Entry(
            f"component:{c.name}",
            c.name,
            "deep_link" if c.is_deep_link else "manifest",
            c.barrier,
            c.xml_path,
            c.permission,
        )
        for c in resolved
        if c.is_entry_point
    ]
    if dyn_exported:
        out += [Entry(f"component:{d}", d, "dynamic_receiver", "none", None, None) for d in dyn]
    return sorted(out, key=lambda e: (e.kind != "deep_link", BARRIER_RANK.get(e.barrier, 1), e.component))


def compute(paths: ApkPaths, max_depth: int = 12) -> list[dict[str, Any]]:
    m = Manifest.model_validate(store.read_json(paths.manifest_json, "manifest"))
    resolved = resolve_manifest(m)
    methods = store.read_jsonl(paths.methods, "method")
    cg = store.read_json(paths.callgraph, "callgraph")
    strings = store.read_jsonl(paths.strings, "string_ref") if paths.strings.is_file() else []
    comp_names = {c.name for c in resolved}
    dyn, dyn_exported = dynamic_receivers(methods, cg, comp_names, m.target_sdk or m.min_sdk)
    actions = {c.name: list(c.actions) for c in resolved}
    g = build_graph(
        methods, cg, resolved, strings, paths.sources if paths.sources.is_dir() else None, actions
    )
    for d in dyn:  # lifecycle edges for runtime-registered receivers
        for meth in methods:
            if top_class(owner(meth["signature"])) == top_class(d) and owner(meth["signature"]).startswith(d):
                g.add(f"component:{d}", meth["signature"], "lifecycle")
    g.finalize()
    entries = entries_for(resolved, dyn, dyn_exported)
    reach = {e.node: bfs(g, e.node, max_depth) for e in entries}
    callees: dict[str, list[str]] = defaultdict(list)
    for a, b in cg.get("edges", []):
        callees[a].append(b)
    by_comp = {c.name: c for c in resolved}
    out = []
    for cand in store.read_jsonl(paths.candidates, "candidate") if paths.candidates.is_file() else []:
        out.append(_tier_for(cand, entries, reach, g, callees, by_comp, max_depth))
    return out


def _tier_for(
    cand: dict[str, Any],
    entries: list[Entry],
    reach: dict[str, dict[str, Any]],
    g: Graph,
    callees: dict[str, list[str]],
    by_comp: dict[str, ResolvedComponent],
    max_depth: int,
) -> dict[str, Any]:
    sink = cand.get("sink_method")
    target = sink or (f"component:{cand['component']}" if cand.get("component") else None)
    rc = by_comp.get(cand.get("component") or "")
    base = {"candidate_id": cand["candidate_id"], "manifest_invalid": bool(rc and rc.manifest_invalid)}
    if target is None:
        return {
            **base,
            "tier": "UNKNOWN",
            "barrier": None,
            "entry_points": [],
            "path": [],
            "guards": [],
            "unresolved": ["candidate has neither a sink method nor a component"],
        }
    hits = [e for e in entries if target == e.node or target in reach[e.node]]
    if hits:
        best = hits[0]  # entries are sorted: deep links first, then weakest barrier
        path = [] if target == best.node else path_to(reach[best.node], best.node, target)
        guards = [gd for edge in path for gd in guards_in(edge["to"], callees)]
        weakest = min((e.barrier for e in hits), key=lambda b: BARRIER_RANK.get(b, 1))
        eps = [
            {
                "component": e.component,
                "kind": e.kind,
                "xml_path": e.xml_path,
                "permission": e.permission,
                "protection_level": e.barrier,
            }
            for e in hits
        ]
        return {
            **base,
            "tier": "T1" if best.kind == "deep_link" else "T2",
            "barrier": weakest,
            "entry_points": eps,
            "path": path,
            "guards": guards,
            "unresolved": [],
        }
    if not sink:
        tier = "T3"  # manifest candidate whose component is not an entry point (or signature-protected)
        unresolved: list[str] = []
    elif g.incoming.get(sink, 0) == 0:
        tier, unresolved = "UNKNOWN", [f"no resolved caller of {sink} (reflection or framework callback?)"]
    else:
        tier, unresolved = "T3", []
    return {
        **base,
        "tier": tier,
        "barrier": None,
        "entry_points": [],
        "path": [],
        "guards": [],
        "unresolved": unresolved,
    }


def run_reachability(paths: ApkPaths, max_depth: int = 12) -> dict[str, int]:
    recs = compute(paths, max_depth)
    store.write_jsonl(paths.reachability, recs, "reachability")
    counts: dict[str, int] = defaultdict(int)
    for r in recs:
        counts[r["tier"]] += 1
    return dict(counts)


def batch_reachability(shas: list[str], run_root: Any, max_depth: int = 12) -> dict[str, int]:
    """Reachability for every APK with candidates; failures recorded in status.json, never raised."""
    import logging

    from egavd.extract.pipeline import read_status, write_status
    from egavd.store import RunPaths

    log = logging.getLogger(__name__)
    run = RunPaths(run_root)
    totals: dict[str, int] = defaultdict(int)
    for sha in shas:
        paths = run.apk(sha)
        st = read_status(paths)
        if not st or not paths.candidates.is_file():
            totals["skipped"] += 1
            continue
        stages = dict(st["stages"])
        try:
            counts = run_reachability(paths, max_depth)
            stages["reachability"] = {"usable": True, **counts}
            for k, v in counts.items():
                totals[k] += v
        except Exception as exc:  # golden rule 6
            log.exception("%s: reachability failed", sha[:8])
            stages["reachability"] = {"usable": False, "post_error": f"{type(exc).__name__}: {exc}"[-2000:]}
            totals["failed"] += 1
        write_status(paths, sha, stages)
    return dict(totals)
