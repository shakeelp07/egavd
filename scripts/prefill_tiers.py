"""Suggest reachability tiers for every vulnerable label (drafts and confirmed), for review (M1).

Run inside Docker (parses APK manifests). Writes data/review/tier_review.{csv,html}.
"""

from __future__ import annotations

import csv
import io
import logging
from collections import Counter
from pathlib import Path
from typing import Annotated, Any

import typer

from egavd import store
from egavd.dataset.ingest import read_index
from egavd.dataset.prefill import ApkView, load_apk_view
from egavd.dataset.review import render_tier_html
from egavd.dataset.tiers_prefill import component_facts, home_class, suggest_tier

log = logging.getLogger("prefill_tiers")
LABEL_FILES = ("data/labels.draft.jsonl", "data/labels.draft.droidbench.jsonl",
               "data/labels.draft.iccbench.jsonl", "data/labels.draft.insecurebank.jsonl",
               "data/labels.jsonl")
COLUMNS = ("label_id", "source", "benchmark", "class_id", "location", "suggested_tier", "basis", "decision",
           "comment")


def collect_labels(files: list[Path]) -> list[dict[str, Any]]:
    """Vulnerable labels from all files; a confirmed copy (labels.jsonl, read last) replaces its draft."""
    by_id: dict[str, dict[str, Any]] = {}
    for f in files:
        if f.is_file():
            for lab in store.read_jsonl(f, "label"):
                if lab["is_vulnerable"]:
                    by_id[lab["label_id"]] = lab
    return sorted(by_id.values(), key=lambda lab: (lab["source"], lab["family"], lab["label_id"]))


def main(
    apks_dir: Annotated[Path, typer.Option(help="Content-addressed APK store")] = Path("data/apks"),
    index: Annotated[Path, typer.Option(help="APK index CSV")] = Path("data/apk_index.csv"),
    review_dir: Annotated[Path, typer.Option(help="Where review files go")] = Path("data/review"),
) -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    records = read_index(index)
    attacker_families = {r.family for r in records if r.source == "ghera" and r.variant == "malicious"}
    views: dict[str, ApkView] = {}
    rows: list[dict[str, str]] = []
    for lab in collect_labels([Path(f) for f in LABEL_FILES]):
        sha = lab["apk_sha256"]
        if sha not in views:
            views[sha] = load_apk_view(apks_dir / f"{sha}.apk")
        v = views[sha]
        facts = component_facts(v.manifest_xml, v.target_sdk, v.min_sdk) if v.manifest_xml else {}
        tier, basis = suggest_tier(lab, facts, lab["family"] in attacker_families)
        home = home_class(lab) or ""
        rows.append({
            "label_id": lab["label_id"], "source": lab["source"], "benchmark": lab["family"],
            "class_id": lab["class_id"],
            "location": " ".join(x for x in (lab.get("component"), lab.get("method_signature")) if x),
            "suggested_tier": tier, "basis": basis, "decision": "", "comment": "",
            "manifest": v.manifest.get(home, ""), "notes": lab.get("notes", "")[:400],
        })
    review_dir.mkdir(parents=True, exist_ok=True)
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=COLUMNS, lineterminator="\n", extrasaction="ignore")
    w.writeheader()
    w.writerows(rows)
    (review_dir / "tier_review.csv").write_text("﻿" + buf.getvalue(), encoding="utf-8", newline="")
    (review_dir / "tier_review.html").write_text(render_tier_html(rows), encoding="utf-8", newline="\n")
    log.info("%d vulnerable labels; suggested tiers: %s -> %s", len(rows),
             dict(Counter(r["suggested_tier"] for r in rows).most_common()), review_dir / "tier_review.html")


if __name__ == "__main__":
    typer.run(main)
