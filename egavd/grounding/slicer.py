"""Build the numbered evidence slice for each candidate (M5; docs/ARCHITECTURE.md "Evidence IDs")."""

from __future__ import annotations

import logging
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any

from lxml import etree

from egavd import store
from egavd.config import Config
from egavd.grounding.rag import CLASS_MASVS, Retriever, query_for
from egavd.store import ApkPaths

log = logging.getLogger(__name__)
CHARS_PER_TOKEN = 4
MAX_TAINT_STEPS = 30
MAX_CALLERS = 4
MAX_ELEMENT_CHARS = 1500
A = "{http://schemas.android.com/apk/res/android}"


def estimate_tokens(text: str) -> int:
    return len(text) // CHARS_PER_TOKEN + 1


@dataclass
class ApkContext:
    """Everything the slicer reads for one APK, loaded once."""

    paths: ApkPaths
    methods: dict[str, dict[str, Any]]
    callers: dict[str, list[str]]
    manifest: dict[str, Any]
    manifest_root: Any
    files: dict[str, list[str]] = field(default_factory=dict)

    @classmethod
    def load(cls, paths: ApkPaths) -> ApkContext:
        methods = {m["signature"]: m for m in store.read_jsonl(paths.methods, "method")}
        callers: dict[str, list[str]] = defaultdict(list)
        if paths.callgraph.is_file():
            for a, b in store.read_json(paths.callgraph, "callgraph")["edges"]:
                callers[b].append(a)
        manifest = store.read_json(paths.manifest_json, "manifest") if paths.manifest_json.is_file() else {}
        root = None
        if paths.manifest_xml.is_file():
            root = etree.fromstring(
                paths.manifest_xml.read_bytes(),
                parser=etree.XMLParser(resolve_entities=False, no_network=True),
            )
        return cls(paths, methods, {k: sorted(set(v)) for k, v in callers.items()}, manifest, root)

    def lines(self, rel: str) -> list[str]:
        if rel not in self.files:
            try:
                self.files[rel] = (
                    (self.paths.sources / rel).read_text(encoding="utf-8", errors="replace").split("\n")
                )
            except OSError:
                self.files[rel] = []
        return self.files[rel]

    def method_code(self, sig: str) -> dict[str, Any] | None:
        m = self.methods.get(sig)
        if not m or not m.get("file") or not m.get("start_line"):
            return None
        body = self.lines(m["file"])[m["start_line"] - 1 : m["end_line"]]
        if not body:
            return None
        return {
            "type": "code",
            "method": sig,
            "file": m["file"],
            "lines": [m["start_line"], m["end_line"]],
            "text": "\n".join(body),
        }

    def class_code(self, sig: str) -> dict[str, Any] | None:
        m = self.methods.get(sig)
        if not m or not m.get("file"):
            return None
        body = self.lines(m["file"])
        return {
            "type": "code",
            "method": sig,
            "file": m["file"],
            "lines": [1, max(1, len(body))],
            "text": "\n".join(body),
        }

    def component(self, name: str | None) -> dict[str, Any] | None:
        for c in self.manifest.get("components", []):
            if c["name"] == name:
                return c  # type: ignore[no-any-return]
        return None

    def element_text(self, xml_path: str) -> str:
        if self.manifest_root is None:
            return ""
        try:
            found = self.manifest_root.xpath(xml_path.replace("/manifest", ".", 1))
        except etree.XPathError:
            return ""
        if not found:
            return ""
        return etree.tostring(found[0], encoding="unicode", with_tail=False)[:MAX_ELEMENT_CHARS]


def _component_of(sig: str | None, ctx: ApkContext) -> str | None:
    if not sig:
        return None
    top = sig[1:].split(":", 1)[0].split("$", 1)[0]
    return top if ctx.component(top) else None


def manifest_evidence(cand: dict[str, Any], ctx: ApkContext) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if cand.get("producer") == "manifest_rules" and not cand.get("component"):
        raw = cand.get("raw") or {}
        xml_path = cand.get("manifest_xml_path") or "/manifest/application"
        text = ctx.element_text(xml_path)
        text = text.split(">", 1)[0] + ">" if text else ""
        out.append(
            {
                "type": "manifest",
                "xml_path": xml_path,
                "attribute": raw.get("attribute"),
                "value": raw.get("value"),
                "text": text or f'{raw.get("attribute")}="{raw.get("value")}"',
            }
        )
        return out
    name = cand.get("component") or _component_of(cand.get("sink_method"), ctx)
    comp = ctx.component(name)
    if comp is None:
        return out
    text = ctx.element_text(comp["xml_path"])
    attrs = [
        ("android:exported", comp.get("exported_attr")),
        ("android:permission", comp.get("permission")),
        ("android:readPermission", comp.get("read_permission")),
        ("android:writePermission", comp.get("write_permission")),
    ]
    shown = [(a, v) for a, v in attrs if v is not None] or [("android:name", comp["name"].rsplit(".", 1)[-1])]
    for attr, value in shown:
        out.append(
            {
                "type": "manifest",
                "xml_path": comp["xml_path"],
                "attribute": attr,
                "value": value,
                "text": text or f'<{comp["type"]} {attr}="{value}">',
            }
        )
    return out


SYNTHETIC_CLASSES = ("dummyMainClass",)  # FlowDroid's generated entry-point harness (not in the APK)


def is_synthetic(sig: str) -> bool:
    return sig.startswith(tuple(f"<{c}:" for c in SYNTHETIC_CLASSES))


def taint_evidence(cand: dict[str, Any]) -> list[dict[str, Any]]:
    """FlowDroid path steps as evidence; synthetic harness steps are dropped (unverifiable)."""
    steps: list[dict[str, Any]] = []
    for s in cand.get("taint_path") or []:
        if is_synthetic(s["method"]):
            continue
        item = {"type": "taint_step", "method": s["method"], "text": s["statement"]}
        if not steps or steps[-1] != item:
            steps.append(item)
    if len(steps) > MAX_TAINT_STEPS:
        half = MAX_TAINT_STEPS // 2
        steps = steps[:half] + steps[-half:]
    return steps


def caller_evidence(sig: str | None, ctx: ApkContext, depth: int) -> list[dict[str, Any]]:
    if not sig or depth <= 0:
        return []
    out: list[dict[str, Any]] = []
    seen = {sig}
    q = deque([(sig, 0)])
    while q and len(out) < MAX_CALLERS:
        node, d = q.popleft()
        if d >= depth:
            continue
        for c in ctx.callers.get(node, []):
            if c in seen:
                continue
            seen.add(c)
            code = ctx.method_code(c)
            if code is not None:
                out.append(code)
                if len(out) >= MAX_CALLERS:
                    break
            q.append((c, d + 1))
    return out


def build_slice(
    cand: dict[str, Any],
    ctx: ApkContext,
    reach: dict[str, Any] | None,
    cfg: Config,
    retriever: Retriever | None,
) -> dict[str, Any]:
    g = cfg.grounding
    sink = cand.get("sink_method")
    core: list[dict[str, Any]] = []
    code = (ctx.class_code(sink) if g.whole_class else ctx.method_code(sink)) if sink else None
    if code is not None:
        core.append(code)
    taint = taint_evidence(cand) if g.use_taint_facts else []
    manifest = manifest_evidence(cand, ctx)
    icc = [
        {
            "type": "icc_edge",
            "method": e["from"] if e["from"].startswith("<") else None,
            "text": f"{e['from']} -> {e['to']} ({e['edge']})"
            + (f" via {e['call_site']}" if e.get("call_site") else ""),
        }
        for e in (reach or {}).get("path", [])
        if e["edge"].startswith("icc_")
    ]
    guards = [
        {"type": "guard", "method": gd["method"], "text": f"{gd['kind']}: {gd['statement']}"}
        for gd in (reach or {}).get("guards", [])
    ]
    callers = [] if g.whole_class else caller_evidence(sink, ctx, g.caller_depth)
    standards: list[dict[str, Any]] = []
    if g.rag.enabled and retriever is not None:
        raw = cand.get("raw") or {}
        cwes = cfg.classes.get(cand["class_id"], [])
        refs = [retriever.by_id[c].ref for c in cwes if c in retriever.by_id]
        q = query_for(
            cand["class_id"],
            refs,
            raw.get("sink_api") if isinstance(raw, dict) else None,
            raw.get("detail") if isinstance(raw, dict) else None,
        )
        for ch in retriever.retrieve(cwes, q, g.rag.top_k, CLASS_MASVS.get(cand["class_id"])):
            standards.append(
                {"type": "standard", "standard_ref": ch.id, "text": f"{ch.ref}. {ch.text}"[:800]}
            )
    if not core and not manifest and not taint:
        core.append(
            {"type": "code", "method": sink, "text": cand.get("sink_statement") or "(no code available)"}
        )

    truncated = False

    def total(parts: list[list[dict[str, Any]]]) -> int:
        return sum(estimate_tokens(e["text"]) + 12 for p in parts for e in p)

    budget = g.slice_token_budget
    while callers and total([core, taint, manifest, icc, guards, callers, standards]) > budget:
        callers.pop()  # trim callers first (farthest are last)
        truncated = True
    while len(taint) > 6 and total([core, taint, manifest, icc, guards, callers, standards]) > budget:
        taint = taint[:3] + taint[-3:]
        truncated = True
    if total([core, taint, manifest, icc, guards, callers, standards]) > budget and core:
        keep_chars = max(400, (budget - total([taint, manifest, icc, guards, standards])) * CHARS_PER_TOKEN)
        if len(core[0]["text"]) > keep_chars:
            core[0] = {**core[0], "text": core[0]["text"][:keep_chars]}
            truncated = True
    items = core + taint + manifest + icc + guards + callers + standards
    evidence = []
    for i, e in enumerate(items, 1):
        evidence.append({"id": f"E{i}", **{k: v for k, v in e.items() if v is not None}})
    return {
        "candidate_id": cand["candidate_id"],
        "class_id": cand["class_id"],
        "deterministic_tier": (reach or {}).get("tier", "UNKNOWN"),
        "token_estimate": sum(estimate_tokens(e["text"]) + 12 for e in evidence),
        "truncated": truncated,
        "evidence": evidence,
    }


def run_slicing(paths: ApkPaths, cfg: Config, retriever: Retriever | None) -> int:
    if not paths.candidates.is_file():
        return 0
    ctx = ApkContext.load(paths)
    reach = {}
    if paths.reachability.is_file():
        reach = {r["candidate_id"]: r for r in store.read_jsonl(paths.reachability, "reachability")}
    n = 0
    for cand in store.read_jsonl(paths.candidates, "candidate"):
        sl = build_slice(cand, ctx, reach.get(cand["candidate_id"]), cfg, retriever)
        store.write_json(paths.slice(cand["candidate_id"]), sl, "slice")
        n += 1
    return n
