"""Suggest a reachability tier for each vulnerable label, for review (M1).

Independent of M4 by design (docs/DECISIONS.md): only the label's *own* component's manifest facts and
benchmark evidence are used; no call-graph or ICC paths. Everything else is ``UNKNOWN`` for the reviewer.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from lxml import etree

A = "{http://schemas.android.com/apk/res/android}"
COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")


@dataclass(frozen=True)
class ComponentFacts:
    name: str
    tag: str
    exported: bool
    permission: str | None
    protection: str  # none | normal | dangerous | signature | framework | unknown_external
    deep_link: bool
    launcher: bool


def _full(pkg: str, name: str) -> str:
    if name.startswith("."):
        return pkg + name
    return name if "." in name else f"{pkg}.{name}"


def component_facts(manifest_xml: str, target_sdk: int | None, min_sdk: int | None = None
                    ) -> dict[str, ComponentFacts]:
    """Effective exported / permission / deep-link facts per component (REACHABILITY.md §1-3 only)."""
    root = etree.fromstring(manifest_xml.encode())
    pkg = root.get("package") or ""
    t = target_sdk or min_sdk or 1
    declared = {p.get(f"{A}name"): (p.get(f"{A}protectionLevel") or "normal")
                for p in root.iter("permission")}
    app = root.find("application")
    app_perm = app.get(f"{A}permission") if app is not None else None
    out: dict[str, ComponentFacts] = {}
    for el in root.iter(*COMPONENT_TAGS):
        tag = el.tag
        name = _full(pkg, el.get(f"{A}name") or "")
        filters = el.findall("intent-filter")
        attr = el.get(f"{A}exported")
        if attr is not None:
            exported = attr.lower() == "true"
        elif tag == "provider":
            exported = t <= 16
        else:
            exported = bool(filters)
        perm = el.get(f"{A}permission")
        if tag == "provider":
            perm = perm or el.get(f"{A}readPermission") or el.get(f"{A}writePermission")
        perm = perm or app_perm
        if perm is None:
            protection = "none"
        elif perm in declared:
            level = declared[perm] or "normal"
            protection = "signature" if "signature" in level else level.split("|")[0]
        elif perm.startswith("android.permission."):
            protection = "framework"
        else:
            protection = "unknown_external"
        deep = launcher = False
        for f in filters:
            actions = {a.get(f"{A}name") for a in f.findall("action")}
            cats = {c.get(f"{A}name") for c in f.findall("category")}
            schemes = {d.get(f"{A}scheme") for d in f.findall("data")} - {None}
            deep |= "android.intent.action.VIEW" in actions and "android.intent.category.BROWSABLE" in cats \
                and bool(schemes)
            launcher |= "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in cats
        out[name] = ComponentFacts(name, tag, exported, perm, protection, deep, launcher)
    return out


def home_class(label: dict[str, Any]) -> str | None:
    """The top-level class a label lives in (component, or the method's outer class)."""
    if label.get("component"):
        return str(label["component"]).split("$")[0]
    sig = label.get("method_signature")
    if not sig:
        return None
    return str(sig)[1:].split(":")[0].split("$")[0]


def suggest_tier(label: dict[str, Any], facts: dict[str, ComponentFacts], attacker_app: bool
                 ) -> tuple[str, str]:
    """(tier, basis) for one vulnerable label. Basis says exactly which evidence was used."""
    home = home_class(label)
    c = facts.get(home or "")
    if c is not None and c.exported:
        perm = f" (permission {c.permission}, {c.protection})" if c.permission else " (no permission)"
        if c.deep_link:
            return "T1", f"{c.tag} {c.name} is exported with a VIEW+BROWSABLE deep link{perm}"
        if c.protection == "signature":
            return "T3", f"{c.tag} {c.name} is exported but behind a signature permission{perm}"
        what = "launcher activity" if c.launcher else c.tag
        note = "; check the framework permission's level" if c.protection == "framework" else ""
        return "T2", f"{what} {c.name} is exported{perm}: another app can start it{note}"
    if attacker_app:
        where = f"{home} is not an exported component" if home else "no component"
        return "T2", f"benchmark ships an attacker (Malicious) app that exploits it; {where}"
    if c is not None:
        return "UNKNOWN", (f"{c.tag} {c.name} is not exported: reviewer decides whether a path from an "
                           "exported component (including the launcher) reaches it")
    return "UNKNOWN", (f"{home} is not a manifest component (helper or dynamically registered): reviewer "
                       "decides whether a path from an exported component reaches it")
