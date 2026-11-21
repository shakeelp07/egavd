"""Draft Ghera labels from ``data/prefill/ghera_map.yaml`` + benchmark sources + the APKs' dex.

A human confirms every draft (``confirmed=false`` until then). See ``docs/DECISIONS.md`` for the rules:
vulnerable labels come from anchor matches in the Benign* sources; secure-twin labels point to the same
method (or component) in the Secure APK. Signatures are taken from the APK, never written by hand.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, model_validator

from egavd.dataset.ingest import ANDROID_NS, ApkRecord
from egavd.dataset.javasrc import ANON, Location, find_anchor, is_anon, simple_type
from egavd.extract.soot import class_name_from_dalvik, soot_signature

log = logging.getLogger(__name__)

MANIFEST_ONLY = frozenset({"exported_component"})


# --- the map ----------------------------------------------------------------------------------------


class MapEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    class_id: str
    cwe: list[str] = []
    anchor: str | None = None
    file: str | None = None
    component: str | None = None
    with_method: bool = False  # exported_component: also record the anchor's method

    @model_validator(mode="after")
    def _locator(self) -> MapEntry:
        if self.anchor is None and self.component is None:
            raise ValueError("give an anchor, a component, or both")
        if self.anchor is not None:
            re.compile(self.anchor)
        if (self.component is not None or self.with_method) and self.class_id not in MANIFEST_ONLY:
            raise ValueError("component / with_method only apply to manifest-level classes")
        if self.component is not None and self.anchor is not None and not self.with_method:
            raise ValueError("anchor + component needs with_method: true (the anchor gives the method)")
        return self


class GheraMap(BaseModel):
    model_config = ConfigDict(extra="forbid")

    benchmarks: dict[str, MapEntry]
    out_of_scope: dict[str, str] = {}

    @model_validator(mode="after")
    def _disjoint(self) -> GheraMap:
        both = sorted(set(self.benchmarks) & set(self.out_of_scope))
        if both:
            raise ValueError(f"benchmarks both mapped and out of scope: {both}")
        return self


def load_ghera_map(path: Path, classes: Mapping[str, list[str]]) -> GheraMap:
    gmap = GheraMap.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    for name, e in gmap.benchmarks.items():
        if e.class_id not in classes:
            raise ValueError(f"{name}: unknown class_id {e.class_id!r}")
        bad = set(e.cwe) - set(classes[e.class_id])
        if bad:
            raise ValueError(f"{name}: CWE {sorted(bad)} not allowed for {e.class_id}")
    return gmap


def ghera_benchmarks(raw_dir: Path) -> list[str]:
    """``<Category>/<Benchmark>`` folders under ``raw_dir/ghera`` with a README.md and at least one APK.

    This skips helper folders (``Misc/LocalServer``, ``TemplateCategory``) that ship no app.
    """
    root = raw_dir / "ghera"
    return sorted(p.parent.relative_to(root).as_posix() for p in root.glob("*/*/README.md")
                  if next(p.parent.rglob("*.apk"), None) is not None)


def coverage_errors(gmap: GheraMap, benchmarks: Iterable[str]) -> list[str]:
    have = set(gmap.benchmarks) | set(gmap.out_of_scope)
    want = set(benchmarks)
    return ([f"benchmark not in map: {b}" for b in sorted(want - have)]
            + [f"map entry has no benchmark folder: {b}" for b in sorted(have - want)])


# --- APK view ---------------------------------------------------------------------------------------


@dataclass(frozen=True)
class DexMethod:
    class_name: str  # dotted, with $ for nested classes
    name: str
    signature: str  # Soot format


@dataclass
class ApkView:
    methods: list[DexMethod]
    components: frozenset[str]  # manifest activities/services/receivers/providers
    manifest: dict[str, str] = field(default_factory=dict)  # component name -> its manifest XML
    target_sdk: int | None = None
    manifest_xml: str = ""  # the whole decoded AndroidManifest.xml
    min_sdk: int | None = None

    @property
    def classes(self) -> frozenset[str]:
        return frozenset(m.class_name for m in self.methods)


def load_apk_view(apk: Path) -> ApkView:  # pragma: no cover - needs androguard + a real APK (Docker)
    """Defined methods (not references) and manifest components, parsed statically by androguard."""
    from loguru import logger as _loguru

    _loguru.disable("androguard")
    from androguard.core.apk import APK
    from androguard.core.dex import DEX

    a = APK(str(apk))
    methods: list[DexMethod] = []
    for raw in a.get_all_dex():
        for cls in DEX(raw).get_classes():
            cname = cls.get_name()
            for m in cls.get_methods():
                methods.append(DexMethod(class_name_from_dalvik(cname), m.get_name(),
                                         soot_signature(cname, m.get_name(), m.get_descriptor())))
    comps = [*a.get_activities(), *a.get_services(), *a.get_receivers(), *a.get_providers()]
    manifest: dict[str, str] = {}
    full_xml = ""
    root = a.get_android_manifest_xml()
    pkg = a.get_package() or ""
    if root is not None:
        from lxml import etree

        for el in root.iter("activity", "activity-alias", "service", "receiver", "provider"):
            name = el.get(f"{ANDROID_NS}name") or ""
            full = pkg + name if name.startswith(".") else (name if "." in name else f"{pkg}.{name}")
            manifest[full] = etree.tostring(el, pretty_print=True).decode()
        full_xml = etree.tostring(root, pretty_print=True).decode()
    sdk = a.get_target_sdk_version()
    msdk = a.get_min_sdk_version()
    return ApkView(sorted(set(methods), key=lambda d: d.signature), frozenset(comps), manifest,
                   int(sdk) if sdk else None, full_xml, int(msdk) if msdk else None)


# --- resolution -------------------------------------------------------------------------------------


def class_regex(loc: Location) -> re.Pattern[str]:
    parts = [r"\$" + (p[len(ANON):] or r"\d+") if is_anon(p) else r"\$" + re.escape(p)
             for p in loc.class_path[1:]]
    head = re.escape(loc.top_class)
    return re.compile(head + "".join(parts))


def named_class(loc: Location) -> str:
    """The innermost named class around ``loc`` (anonymous classes are stripped)."""
    path: list[str] = []
    for p in loc.class_path:
        if is_anon(p):
            break
        path.append(p)
    head = f"{loc.package}.{path[0]}" if loc.package else path[0]
    return "$".join([head, *path[1:]])


def soot_param_types(sig: str) -> tuple[str, ...]:
    inside = sig[sig.index("(") + 1:sig.rindex(")")]
    return tuple(simple_type(p) for p in inside.split(",")) if inside else ()


def resolve_method_by_package(loc: Location, view: ApkView) -> list[str]:
    """Fallback when the APK's class name differs from the source (seen in DroidBench): the unique method
    with the same name and parameter types in the same package, or nothing."""
    if loc.method is None or not loc.package:
        return []
    cands = sorted({m.signature for m in view.methods
                    if m.name == loc.method and m.class_name.rsplit(".", 1)[0] == loc.package
                    and (loc.params is None or soot_param_types(m.signature) == loc.params)})
    return cands if len(cands) == 1 else []


def resolve_method(loc: Location, view: ApkView) -> list[str]:
    """Soot signatures for ``loc``'s method; overloads are told apart by simple parameter type names."""
    if loc.method is None:
        return []
    rx = class_regex(loc)
    sigs = sorted({m.signature for m in view.methods if m.name == loc.method and rx.fullmatch(m.class_name)})
    if loc.params is not None and len(sigs) > 1:
        exact = [s for s in sigs if soot_param_types(s) == loc.params]
        if exact:
            return exact
    return sigs


# --- sources ----------------------------------------------------------------------------------------


def java_files(variant_dir: Path, file_rx: str | None) -> list[Path]:
    roots = [variant_dir / "app" / "src" / "main" / "java"]
    if not roots[0].is_dir():
        roots = sorted(p for p in variant_dir.rglob("java") if p.parent.name == "main")
    files = sorted({f for r in roots for f in r.rglob("*.java")}, key=lambda p: p.as_posix())
    if file_rx:
        rx = re.compile(file_rx)
        files = [f for f in files if rx.search(f.name)]
    return files


@dataclass(frozen=True)
class Hit:
    loc: Location
    file: str  # relative to the raw dir, POSIX
    snippet: str


def search(raw_dir: Path, variant_dir: Path, entry: MapEntry) -> list[Hit]:
    assert entry.anchor is not None
    rx = re.compile(entry.anchor)
    hits: list[Hit] = []
    for f in java_files(variant_dir, entry.file):
        src = f.read_text(encoding="utf-8", errors="replace")
        for loc, snippet in find_anchor(src, rx):
            hits.append(Hit(loc, f.relative_to(raw_dir).as_posix(), snippet))
    return hits


def readme_summary(bench_dir: Path) -> str:
    try:
        text = (bench_dir / "README.md").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    m = re.search(r"^# Summary\s*\n(.*?)(?:\n#|\Z)", text, re.S | re.M)
    return " ".join(m.group(1).split()) if m else ""


# --- driver -----------------------------------------------------------------------------------------


@dataclass
class Draft:
    apk: ApkRecord
    class_id: str
    cwe: list[str]
    method_signature: str | None
    component: str | None
    source_ref: str
    snippet: str
    file: str | None = None  # raw-relative Java file the label points into
    line: int = 0
    span: tuple[int, int] = (0, 0)
    sink_api: str | None = None
    extra_note: str = ""

    @property
    def location(self) -> str:
        return " ".join(x for x in (self.component, self.method_signature) if x)


@dataclass
class PrefillResult:
    labels: list[dict[str, Any]] = field(default_factory=list)
    review: list[dict[str, str]] = field(default_factory=list)
    drafts: dict[str, tuple[str, Draft]] = field(default_factory=dict)  # label_id -> (benchmark, draft)
    views: dict[str, ApkView] = field(default_factory=dict)  # sha256 -> parsed APK
    misses: list[str] = field(default_factory=list)


REVIEW_COLUMNS = ("label_id", "benchmark", "variant", "class_id", "cwe", "location", "source_ref", "snippet",
                  "readme_summary", "decision", "comment", "round1_decision", "round1_comment")


def _variant_dir(raw_dir: Path, apk: ApkRecord) -> Path | None:
    parts = Path(apk.raw_path).parts
    return raw_dir.joinpath(*parts[:4]) if len(parts) > 4 else None


def _drafts_for(raw_dir: Path, bench: str, entry: MapEntry, apks: list[ApkRecord],
                view: Callable[[ApkRecord], ApkView], misses: list[str]) -> list[Draft]:
    drafts: list[Draft] = []
    vulnerable = [a for a in apks if a.variant == "benign"]
    secure = [a for a in apks if a.variant == "secure"]
    manifest_only = entry.class_id in MANIFEST_ONLY

    if entry.anchor is None:
        for a in vulnerable + secure:
            if entry.component in view(a).components:
                drafts.append(Draft(a, entry.class_id, entry.cwe, None, entry.component, "map", ""))
            else:
                misses.append(f"{bench} [{a.variant}] {a.app_name}: component {entry.component} "
                              "not in manifest")
        return drafts

    found: list[Hit] = []
    for a in vulnerable:
        vdir = _variant_dir(raw_dir, a)
        if vdir is None:
            misses.append(f"{bench} [{a.variant}] {a.app_name}: no source to search")
            continue
        hits = search(raw_dir, vdir, entry)
        if not hits:
            misses.append(f"{bench} [{a.variant}] {a.app_name}: anchor {entry.anchor!r} not found")
        found.extend(hits)
        drafts.extend(_resolve_hits(bench, a, entry, hits, view(a), misses, manifest_only))

    for a in secure:
        v = view(a)
        vdir = _variant_dir(raw_dir, a)
        own_hits = search(raw_dir, vdir, entry) if vdir else []
        own = _resolve_hits(bench, a, entry, own_hits, v, [], manifest_only)
        own_by_loc = {d.location: d for d in own}
        same = _resolve_hits(bench, a, entry, found, v, [], manifest_only)
        if same:
            # Same method/component as the vulnerable label; show the Secure app's own line when the
            # anchor still matches there, otherwise point back to the vulnerable line.
            for d in same:
                mine = own_by_loc.get(d.location)
                if mine:
                    d.source_ref, d.snippet, d.file, d.line, d.span = (
                        mine.source_ref, mine.snippet, mine.file, mine.line, mine.span)
                else:
                    d.source_ref, d.snippet, d.file, d.line, d.span = (
                        f"fixed version of {d.source_ref}", "", None, 0, (0, 0))
        else:
            same = own
        if not same:
            misses.append(f"{bench} [secure] {a.app_name}: fixed location not found")
        drafts.extend(same)
    return drafts


def _resolve_hits(bench: str, a: ApkRecord, entry: MapEntry, hits: list[Hit], v: ApkView, misses: list[str],
                  manifest_only: bool) -> list[Draft]:
    out: dict[str, Draft] = {}
    for h in hits:
        ref = f"{h.file}:{h.loc.line}"
        if manifest_only:
            comp = entry.component or named_class(h.loc)
            if comp not in v.components and comp not in v.classes:
                misses.append(f"{bench} [{a.variant}] {a.app_name}: class {comp} not in APK ({ref})")
                continue
            if not entry.with_method:
                out.setdefault(comp, Draft(a, entry.class_id, entry.cwe, None, comp, ref, h.snippet, h.file,
                                           h.loc.line, h.loc.span))
                continue
            msigs = resolve_method(h.loc, v)
            if not msigs:
                misses.append(f"{bench} [{a.variant}] {a.app_name}: {h.loc.method} in {named_class(h.loc)} "
                              f"not in dex ({ref})")
            for s in msigs:
                out.setdefault(f"{comp} {s}", Draft(a, entry.class_id, entry.cwe, s, comp, ref, h.snippet,
                                                    h.file, h.loc.line, h.loc.span))
            continue
        sigs = resolve_method(h.loc, v)
        if not sigs:
            misses.append(f"{bench} [{a.variant}] {a.app_name}: {h.loc.method} in {named_class(h.loc)} "
                          f"not in dex ({ref})")
        for s in sigs:
            out.setdefault(s, Draft(a, entry.class_id, entry.cwe, s, None, ref, h.snippet, h.file, h.loc.line,
                                    h.loc.span))
    return list(out.values())


def _manifest_evidence(d: Draft, view: ApkView | None) -> tuple[str | None, str]:
    """XPath-like pointer to the component's manifest element, and its XML, if it is declared there."""
    if d.component is None or view is None or d.component not in view.manifest:
        return None, ""
    xml = view.manifest[d.component]
    m = re.match(r"\s*<([\w-]+)", xml)
    tag = m.group(1) if m else "*"
    return f"/manifest/application/{tag}[@android:name='{d.component}']", xml


def prefill_ghera(raw_dir: Path, index: Iterable[ApkRecord], gmap: GheraMap,
                  view_loader: Callable[[ApkRecord], ApkView]) -> PrefillResult:
    res = PrefillResult()
    by_family: dict[str, list[ApkRecord]] = {}
    for r in index:
        if r.source == "ghera":
            by_family.setdefault(r.family, []).append(r)
    cache: dict[str, ApkView] = {}

    def view(a: ApkRecord) -> ApkView:
        if a.sha256 not in cache:
            cache[a.sha256] = view_loader(a)
        return cache[a.sha256]

    drafts: list[tuple[str, Draft]] = []
    for bench, entry in sorted(gmap.benchmarks.items()):
        apks = sorted(by_family.get(f"ghera/{bench}", []), key=lambda r: r.raw_path)
        if not apks:
            res.misses.append(f"{bench}: no APKs in the index")
            continue
        drafts.extend((bench, d) for d in _drafts_for(raw_dir, bench, entry, apks, view, res.misses))

    return finalize(res, drafts, cache, lambda b: readme_summary(raw_dir / "ghera" / b))


def finalize(res: PrefillResult, drafts: list[tuple[str, Draft]], cache: dict[str, ApkView],
             summary: Callable[[str], str]) -> PrefillResult:
    """Assign stable label IDs and build label records + review rows (shared by every source)."""
    counters: dict[str, int] = {}
    for bench, d in sorted(drafts, key=lambda bd: (bd[1].apk.sha256, bd[1].class_id, bd[1].location)):
        sha = d.apk.sha256
        counters[sha] = counters.get(sha, 0) + 1
        lid = f"L-{sha[:8]}-{counters[sha]}"
        vuln = d.apk.variant != "secure"
        xml_path, xml = _manifest_evidence(d, cache.get(sha))
        if d.file is None and xml:
            d.source_ref, d.snippet = "AndroidManifest.xml (decoded from the APK)", xml.splitlines()[0][:300]
        note = (f"prefill {bench}: {d.source_ref}" + (f": {d.snippet}" if d.snippet else "")
                + (f" [{d.extra_note}]" if d.extra_note else ""))[:600]
        res.labels.append({
            "label_id": lid, "apk_sha256": sha, "source": d.apk.source, "family": d.apk.family,
            "is_vulnerable": vuln, "class_id": d.class_id, "cwe": list(d.cwe), "component": d.component,
            "method_signature": d.method_signature, "sink_api": d.sink_api, "manifest_xml_path": xml_path,
            "reachability_tier": None, "notes": note, "labelled_by": "prefill", "confirmed": False,
        })
        res.drafts[lid] = (bench, d)
        variant = "secure (fixed)" if not vuln else (d.apk.variant or "vulnerable")
        res.review.append({
            "label_id": lid, "benchmark": bench, "variant": variant,
            "class_id": d.class_id, "cwe": " ".join(d.cwe), "location": d.location,
            "source_ref": d.source_ref, "snippet": d.snippet + (f" [{d.extra_note}]" if d.extra_note else ""),
            "readme_summary": summary(bench), "decision": "", "comment": "",
            "round1_decision": "", "round1_comment": "",
        })
    res.labels.sort(key=lambda lab: (lab["family"], not lab["is_vulnerable"], lab["apk_sha256"],
                                     lab["label_id"]))
    res.views = cache
    order = {lab["label_id"]: i for i, lab in enumerate(res.labels)}
    res.review.sort(key=lambda r: order[r["label_id"]])
    return res
