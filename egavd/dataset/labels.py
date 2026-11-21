"""Validate ``data/labels.jsonl`` against the schema, the APK index and the configured classes.

The rules are listed in ``docs/DECISIONS.md``. Hard errors make a label unusable for matching
(``docs/EVALUATION.md``) or for family-based splits; warnings flag work in progress (unconfirmed labels,
missing reachability tier) and become errors with ``strict=True``.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from egavd import store
from egavd.dataset.ingest import ApkRecord

MANIFEST_ONLY_CLASSES = frozenset({"exported_component"})
SOOT_SIG = re.compile(r"^<[\w$.]+: [\w$.\[\]]+ (?:[\w$]+|<init>|<clinit>)\([\w$.\[\],]*\)>$")
VARIANT_EXPECTS_VULNERABLE = {"benign": True, "secure": False}


@dataclass(frozen=True)
class Issue:
    line: int
    label_id: str
    message: str

    def __str__(self) -> str:
        return f"line {self.line} [{self.label_id or '?'}]: {self.message}"


@dataclass
class LabelReport:
    labels: list[dict[str, Any]] = field(default_factory=list)
    errors: list[Issue] = field(default_factory=list)
    warnings: list[Issue] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors

    def counts(self) -> dict[str, Counter[str]]:
        """Per-class counts of vulnerable labels and secure-twin labels."""
        vuln: Counter[str] = Counter()
        secure: Counter[str] = Counter()
        for lab in self.labels:
            (vuln if lab["is_vulnerable"] else secure)[lab["class_id"]] += 1
        return {"vulnerable": vuln, "secure": secure}


def _check_label(lab: dict[str, Any], index: Mapping[str, ApkRecord],
                 classes: Mapping[str, list[str]]) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    sha = lab["apk_sha256"]
    if lab["label_id"].split("-")[1] != sha[:8]:
        errors.append(f"label_id must embed apk_sha256[:8] ({sha[:8]})")

    apk = index.get(sha)
    if apk is None:
        errors.append("apk_sha256 not in apk_index.csv")
    else:
        if lab["source"] != apk.source:
            errors.append(f"source {lab['source']!r} != index source {apk.source!r}")
        if lab.get("family", "") != apk.family:
            errors.append(f"family {lab.get('family', '')!r} != index family {apk.family!r}")
        if apk.variant == "malicious":
            errors.append("APK is an attacker (malicious) app; it must not carry labels")
        expected = VARIANT_EXPECTS_VULNERABLE.get(apk.variant)
        if expected is not None and lab["is_vulnerable"] != expected:
            errors.append(f"is_vulnerable={lab['is_vulnerable']} contradicts APK variant {apk.variant!r}")

    cls = lab["class_id"]
    if cls not in classes:
        errors.append(f"unknown class_id {cls!r} (configured: {', '.join(sorted(classes))})")
    else:
        bad = sorted(set(lab.get("cwe", [])) - set(classes[cls]))
        if bad:
            errors.append(f"CWE {', '.join(bad)} not allowed for {cls} ({', '.join(classes[cls])})")

    sig = lab.get("method_signature")
    if cls in MANIFEST_ONLY_CLASSES:
        if not lab.get("component"):
            errors.append(f"{cls} needs a component")
    elif not sig:
        errors.append(f"{cls} needs a method_signature")
    if sig and not SOOT_SIG.match(sig):
        errors.append(f"method_signature is not Soot format: {sig!r}")

    who = lab.get("labelled_by") or ""
    method = lab.get("review_method")
    if lab.get("confirmed"):
        if not who:
            errors.append("confirmed label needs labelled_by")
        if method is None:
            errors.append("confirmed label needs review_method (human / ai / ai_spotchecked)")
        elif method == "ai" and not who.startswith("ai:"):
            errors.append("review_method ai needs labelled_by 'ai:<model>'")
        elif method in ("human", "ai_spotchecked") and (who.startswith("ai:") or who == "prefill"):
            errors.append(f"review_method {method} needs a human labelled_by, not {who!r}")
    elif method is not None:
        errors.append("review_method is only set on confirmed labels")
    if not lab.get("confirmed"):
        warnings.append("not confirmed by a human")
    if lab["is_vulnerable"] and lab.get("reachability_tier") is None:
        warnings.append("vulnerable label has no reachability_tier")
    return errors, warnings


def validate_labels(path: Path, index: Mapping[str, ApkRecord], classes: Mapping[str, list[str]],
                    *, strict: bool = False) -> LabelReport:
    rep = LabelReport()
    seen_ids: dict[str, int] = {}
    seen_keys: dict[tuple[Any, ...], int] = {}
    with path.open(encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            if not raw.strip():
                continue
            try:
                obj = json.loads(raw)
            except json.JSONDecodeError as exc:
                rep.errors.append(Issue(lineno, "", f"invalid JSON: {exc.msg}"))
                continue
            lid = obj.get("label_id", "") if isinstance(obj, dict) else ""
            try:
                lab = store.validate(obj, "label")
            except store.SchemaValidationError as exc:
                rep.errors.extend(Issue(lineno, str(lid), f"schema: {m}") for m in exc.errors)
                continue
            errs, warns = _check_label(lab, index, classes)
            if lid in seen_ids:
                errs.append(f"duplicate label_id (first on line {seen_ids[lid]})")
            else:
                seen_ids[lid] = lineno
            key = (lab["apk_sha256"], lab["class_id"], lab.get("method_signature"), lab.get("component"))
            if key in seen_keys:
                errs.append(f"same APK/class/method/component as line {seen_keys[key]}")
            else:
                seen_keys[key] = lineno
            rep.errors.extend(Issue(lineno, lid, m) for m in errs)
            (rep.errors if strict else rep.warnings).extend(Issue(lineno, lid, m) for m in warns)
            if not errs:
                rep.labels.append(lab)
    return rep
