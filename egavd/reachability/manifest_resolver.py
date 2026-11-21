"""Effective exported / permission barrier / deep links per component (docs/REACHABILITY.md §1-3)."""

from __future__ import annotations

import csv
import logging
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

from egavd.extract.manifest import parse_manifest
from egavd.models import Component, Manifest
from egavd.store import REPO_ROOT

log = logging.getLogger(__name__)
FRAMEWORK_CSV = REPO_ROOT / "rules" / "framework_permissions.csv"
_RANK = {"none": 0, "normal": 1, "unknown_external": 1, "user_grant_required": 2, "signature": 3}


@dataclass(frozen=True)
class ResolvedComponent:
    name: str
    type: str
    exported: bool
    manifest_invalid: bool
    permission: str | None
    barrier: str  # none | normal | user_grant_required | signature | unknown_external
    is_deep_link: bool
    is_entry_point: bool
    is_launcher: bool = False
    read_permission: str | None = None
    write_permission: str | None = None
    xml_path: str = ""
    actions: tuple[str, ...] = field(default=())


@cache
def framework_permissions(path: Path = FRAMEWORK_CSV) -> dict[str, str]:
    if not path.is_file():
        return {}
    with path.open(encoding="utf-8", newline="") as fh:
        return {r["name"]: r["protection_level"] for r in csv.DictReader(fh)}


def _level(perm: str, declared: dict[str, str], framework: dict[str, str]) -> str:
    if perm in declared:
        raw = declared[perm] or "normal"
        parts = {p.strip() for p in raw.split("|")}
        if "signature" in parts or "signatureOrSystem" in parts:
            return "signature"
        return "dangerous" if "dangerous" in parts else "normal"
    if perm in framework:
        return framework[perm]
    return "unknown_external"


def _barrier(level: str | None) -> str:
    if level is None:
        return "none"
    return {"normal": "normal", "dangerous": "user_grant_required", "signature": "signature"}.get(
        level, "unknown_external")


def resolve_manifest(m: Manifest, framework: dict[str, str] | None = None) -> list[ResolvedComponent]:
    framework = framework_permissions() if framework is None else framework
    t = m.target_sdk or m.min_sdk
    if t is None:
        log.warning("%s: no target/min SDK; assuming 1", m.package)
        t = 1
    declared = {p.name: p.protection_level for p in m.declared_permissions}
    out = []
    for c in m.components:
        out.append(_resolve_component(c, t, declared, framework, m.application_permission))
    return out


def _resolve_component(c: Component, t: int, declared: dict[str, str], framework: dict[str, str],
                       app_perm: str | None) -> ResolvedComponent:
    invalid = False
    if c.exported_attr is not None:
        exported = c.exported_attr == "true"
    elif c.type == "provider":
        exported = t <= 16
    elif c.intent_filters:
        exported = True
        invalid = t >= 31
    else:
        exported = False
    if c.permission:
        perm: str | None = c.permission
        level = _level(c.permission, declared, framework)
    elif c.type == "provider" and (c.read_permission or c.write_permission):
        cands = [p for p in (c.read_permission, c.write_permission) if p]
        levels = {p: _level(p, declared, framework) for p in cands}
        perm = min(cands, key=lambda p: _RANK[_barrier(levels[p])])  # the weaker one is the barrier
        level = levels[perm]
    elif app_perm:
        perm, level = app_perm, _level(app_perm, declared, framework)
    else:
        perm, level = None, None
    barrier = _barrier(level)
    deep = launcher = False
    actions: list[str] = []
    for f in c.intent_filters:
        actions += f.actions
        schemes = [d.scheme for d in f.data if d.scheme]
        acts, cats = set(f.actions), set(f.categories)
        deep |= ("android.intent.action.VIEW" in acts and "android.intent.category.BROWSABLE" in cats
                 and bool(schemes))
        launcher |= "android.intent.action.MAIN" in acts and "android.intent.category.LAUNCHER" in cats
    enabled = c.enabled_attr != "false"
    entry = exported and enabled and barrier != "signature"
    return ResolvedComponent(c.name, c.type, exported, invalid, perm, barrier, deep and entry, entry,
                             launcher, c.read_permission, c.write_permission, c.xml_path, tuple(actions))


def resolve_components(manifest_xml: str, framework_permissions: dict[str, str] | None = None
                       ) -> list[ResolvedComponent]:
    """Spec entry point (tests/test_reachability_spec.py)."""
    return resolve_manifest(parse_manifest(manifest_xml), framework_permissions)
