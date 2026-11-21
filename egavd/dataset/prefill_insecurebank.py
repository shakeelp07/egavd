"""Draft InsecureBankv2 labels from ``data/prefill/insecurebank_map.yaml`` (one app, many vulnerabilities)."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict

from egavd.dataset.ingest import ApkRecord
from egavd.dataset.prefill import (
    MANIFEST_ONLY,
    ApkView,
    Draft,
    MapEntry,
    PrefillResult,
    _resolve_hits,
    finalize,
    search,
)

BENCH = "InsecureBankv2"
SUMMARY = ("Intentionally vulnerable banking app (README list: hardcoded secrets, developer backdoor, "
           "insecure logging, insecure SD-card storage, insecure HTTP, exported components, weak crypto).")


class InsecureBankMap(BaseModel):
    model_config = ConfigDict(extra="forbid")

    apk: str
    source_dir: str
    entries: list[MapEntry]


def load_insecurebank_map(path: Path, classes: Mapping[str, list[str]]) -> InsecureBankMap:
    m = InsecureBankMap.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    for e in m.entries:
        if e.class_id not in classes:
            raise ValueError(f"unknown class_id {e.class_id!r}")
        bad = set(e.cwe) - set(classes[e.class_id])
        if bad:
            raise ValueError(f"CWE {sorted(bad)} not allowed for {e.class_id}")
    return m


def prefill_insecurebank(raw_dir: Path, index: Iterable[ApkRecord], imap: InsecureBankMap,
                         view_loader: Callable[[ApkRecord], ApkView]) -> PrefillResult:
    res = PrefillResult()
    recs = [r for r in index if r.source == "insecurebank"]
    apk = next((r for r in recs if r.raw_path == imap.apk), None)
    for r in recs:
        if r is not apk:
            why = "attacker app" if r.variant == "malicious" else "alternate build"
            res.misses.append(f"{r.raw_path}: not labelled ({why})")
    if apk is None:
        res.misses.append(f"{imap.apk}: canonical APK not in the index")
        return res
    view = view_loader(apk)
    src = raw_dir / imap.source_dir
    drafts: list[tuple[str, Draft]] = []
    for e in imap.entries:
        if e.anchor is None:
            if e.component in view.components:
                drafts.append((BENCH, Draft(apk, e.class_id, e.cwe, None, e.component, "map", "")))
            else:
                res.misses.append(f"component {e.component} not in the manifest")
            continue
        hits = search(raw_dir, src, e)
        if not hits:
            res.misses.append(f"anchor {e.anchor!r} not found")
        drafts.extend((BENCH, d) for d in _resolve_hits(BENCH, apk, e, hits, view, res.misses,
                                                        e.class_id in MANIFEST_ONLY))
    return finalize(res, drafts, {apk.sha256: view}, lambda b: SUMMARY)
