"""Manifest rules: debuggable, allowBackup, cleartext, exported entry points, weak permissions (M3)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from lxml import etree

from egavd import store
from egavd.models import Manifest
from egavd.reachability.manifest_resolver import resolve_manifest
from egavd.store import ApkPaths

APP = "/manifest/application"


def _nsc_permits_cleartext(res_xml: Path, ref: str | None) -> bool:
    """network_security_config with cleartextTrafficPermitted="true" anywhere."""
    if not ref:
        return False
    name = ref.split("/")[-1]
    f = res_xml / f"{name}.xml"
    if not f.is_file():
        return False
    try:
        root = etree.fromstring(
            f.read_bytes(), parser=etree.XMLParser(resolve_entities=False, no_network=True)
        )
    except etree.XMLSyntaxError:
        return False
    return any((el.get("cleartextTrafficPermitted") or "").lower() == "true" for el in root.iter())


def evaluate(m: Manifest, res_xml: Path | None = None) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    f = m.flags
    if f.debuggable:
        out.append(
            {
                "rule_id": "manifest-debuggable",
                "class_id": None,
                "component": None,
                "xml_path": APP,
                "attribute": "android:debuggable",
                "value": "true",
                "detail": "release build is debuggable",
            }
        )
    if f.allow_backup is not False:
        out.append(
            {
                "rule_id": "manifest-allow-backup",
                "class_id": None,
                "component": None,
                "xml_path": APP,
                "attribute": "android:allowBackup",
                "value": "true" if f.allow_backup else None,
                "detail": "app data can be backed up (default true when unset)",
            }
        )
    if f.uses_cleartext_traffic:
        out.append(
            {
                "rule_id": "manifest-cleartext-traffic",
                "class_id": "cleartext_traffic",
                "component": None,
                "xml_path": APP,
                "attribute": "android:usesCleartextTraffic",
                "value": "true",
                "detail": "cleartext HTTP explicitly allowed",
            }
        )
    if res_xml is not None and _nsc_permits_cleartext(res_xml, f.network_security_config):
        out.append(
            {
                "rule_id": "manifest-nsc-cleartext",
                "class_id": "cleartext_traffic",
                "component": None,
                "xml_path": APP,
                "attribute": "android:networkSecurityConfig",
                "value": f.network_security_config,
                "detail": "network security config permits cleartext",
            }
        )
    for rc in resolve_manifest(m):
        if not rc.is_entry_point or rc.is_launcher:
            continue
        if rc.barrier == "none":
            rule, detail = "manifest-exported-no-permission", "exported without a permission"
        elif rc.barrier in ("normal", "unknown_external"):
            rule, detail = "manifest-exported-weak-permission", f"exported behind {rc.barrier} permission"
        else:  # user_grant_required
            rule, detail = "manifest-exported-dangerous-permission", "exported behind a dangerous permission"
        attr = "android:exported" if m.components and _attr_set(m, rc.name) else "android:intent-filter"
        out.append(
            {
                "rule_id": rule,
                "class_id": "exported_component",
                "component": rc.name,
                "xml_path": rc.xml_path,
                "attribute": attr,
                "value": "true",
                "detail": f"{rc.type} {detail}" + (f" ({rc.permission})" if rc.permission else ""),
            }
        )
    out.sort(key=lambda x: (x["rule_id"], x["component"] or "", x["xml_path"]))
    return out


def _attr_set(m: Manifest, name: str) -> bool:
    return any(c.name == name and c.exported_attr is not None for c in m.components)


def run_manifest_rules(paths: ApkPaths) -> int:
    """Write analysis/manifest_findings.json; returns the number of findings."""
    m = Manifest.model_validate(store.read_json(paths.manifest_json, "manifest"))
    findings = evaluate(m, paths.artifacts / "res" / "xml")
    store.write_json(paths.analysis / "manifest_findings.json", {"findings": findings}, "manifest_findings")
    return len(findings)


def component_of(sig: str, components: set[str]) -> str | None:
    """The manifest component whose top-level class owns ``sig``, if any."""
    cls = re.split(r"[$]", sig[1:].split(":", 1)[0])[0]
    return cls if cls in components else None
