"""Normalise an Apktool-decoded AndroidManifest.xml into ``models.Manifest`` (pure, no tools)."""

from __future__ import annotations

import re
from typing import Any

from lxml import etree

from egavd.models import (
    Component,
    DeclaredPermission,
    IntentData,
    IntentFilter,
    Manifest,
    ManifestFlags,
)

A = "{http://schemas.android.com/apk/res/android}"
COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")


def _full(pkg: str, name: str | None) -> str:
    name = name or ""
    if name.startswith("."):
        return pkg + name
    return name if "." in name else f"{pkg}.{name}" if pkg else name


def _bool(v: str | None) -> bool | None:
    if v is None:
        return None
    v = v.strip().lower()
    return True if v == "true" else False if v == "false" else None


def _tf(v: str | None) -> Any:
    b = _bool(v)
    return None if b is None else ("true" if b else "false")


def _int(v: Any) -> int | None:
    try:
        i = int(str(v).strip().strip("'\""))
    except (TypeError, ValueError):
        return None
    return i if i >= 1 else None


def sdk_from_apktool_yml(text: str) -> tuple[int | None, int | None]:
    """minSdkVersion / targetSdkVersion from apktool.yml ``sdkInfo`` (line scan; no YAML tags needed)."""
    mn = re.search(r"^\s*minSdkVersion:\s*'?(\d+)'?", text, re.M)
    tg = re.search(r"^\s*targetSdkVersion:\s*'?(\d+)'?", text, re.M)
    return (_int(mn.group(1)) if mn else None, _int(tg.group(1)) if tg else None)


def _intent_filter(el: Any) -> IntentFilter:
    data = [IntentData(scheme=d.get(f"{A}scheme"), host=d.get(f"{A}host"), port=d.get(f"{A}port"),
                       path=d.get(f"{A}path"), path_prefix=d.get(f"{A}pathPrefix"),
                       path_pattern=d.get(f"{A}pathPattern"), mime_type=d.get(f"{A}mimeType"))
            for d in el.findall("data")]
    return IntentFilter(actions=[a.get(f"{A}name") or "" for a in el.findall("action")],
                        categories=[c.get(f"{A}name") or "" for c in el.findall("category")],
                        data=data, priority=_int(el.get(f"{A}priority")))


def parse_manifest(xml_text: str | bytes, apktool_yml: str | None = None) -> Manifest:
    raw = xml_text.encode() if isinstance(xml_text, str) else xml_text
    root = etree.fromstring(raw, parser=etree.XMLParser(resolve_entities=False, no_network=True))
    pkg = root.get("package") or ""
    sdk = root.find("uses-sdk")
    mn_m = _int(sdk.get(f"{A}minSdkVersion")) if sdk is not None else None
    tg_m = _int(sdk.get(f"{A}targetSdkVersion")) if sdk is not None else None
    ymn, ytg = sdk_from_apktool_yml(apktool_yml) if apktool_yml else (None, None)
    mn, tg = mn_m or ymn, tg_m or ytg
    source = "manifest" if (mn_m or tg_m) else ("apktool_yml" if (mn or tg) else "none")
    app = root.find("application")
    flags = ManifestFlags(
        debuggable=_bool(app.get(f"{A}debuggable")) if app is not None else None,
        allow_backup=_bool(app.get(f"{A}allowBackup")) if app is not None else None,
        uses_cleartext_traffic=_bool(app.get(f"{A}usesCleartextTraffic")) if app is not None else None,
        network_security_config=app.get(f"{A}networkSecurityConfig") if app is not None else None,
    )
    components: list[Component] = []
    if app is not None:
        counters: dict[str, int] = {}
        for el in app:
            if not isinstance(el.tag, str) or el.tag not in COMPONENT_TAGS:
                continue
            counters[el.tag] = counters.get(el.tag, 0) + 1
            alias = el.tag == "activity-alias"
            components.append(Component(
                type=el.tag, name=_full(pkg, el.get(f"{A}name")),  # type: ignore[arg-type]
                target_activity=_full(pkg, el.get(f"{A}targetActivity")) if alias else None,
                exported_attr=_tf(el.get(f"{A}exported")), enabled_attr=_tf(el.get(f"{A}enabled")),
                permission=el.get(f"{A}permission"), read_permission=el.get(f"{A}readPermission"),
                write_permission=el.get(f"{A}writePermission"), authorities=el.get(f"{A}authorities"),
                grant_uri_permissions=bool(_bool(el.get(f"{A}grantUriPermissions"))),
                intent_filters=[_intent_filter(f) for f in el.findall("intent-filter")],
                xml_path=f"/manifest/application/{el.tag}[{counters[el.tag]}]",
            ))
    declared = [DeclaredPermission(name=p.get(f"{A}name") or "",
                                   protection_level=p.get(f"{A}protectionLevel") or "normal")
                for p in root.findall("permission")]
    # some manifests write the tag with a namespace prefix (<android:uses-permission>); match the local name
    uses = sorted({u.get(f"{A}name") or "" for u in root
                   if isinstance(u.tag, str)
                   and etree.QName(u).localname in ("uses-permission", "uses-permission-sdk-23")} - {""})
    return Manifest(package=pkg, min_sdk=mn, target_sdk=tg, sdk_source=source, flags=flags,  # type: ignore[arg-type]
                    application_permission=app.get(f"{A}permission") if app is not None else None,
                    declared_permissions=declared, uses_permissions=uses, components=components)
