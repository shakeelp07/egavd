"""Tier agreement between computed reachability and reference tiers (M4 acceptance: >= 85% on val).

Reference = label tiers (after the tier review) or, with --reference suggestions, the unreviewed tier
suggestions from data/review/tier_review.csv (reported as such; not the acceptance metric).
"""

from __future__ import annotations

import csv
from collections import Counter
from pathlib import Path
from typing import Annotated

import typer

from egavd import store
from egavd.cli import split_apks
from egavd.eval.match import from_candidate, load_eval_labels, match
from egavd.store import REPO_ROOT, RunPaths

TIERS = ("T1", "T2", "T3", "UNKNOWN")


def main(
    split: Annotated[str, typer.Option(help="train | val")] = "val",
    run: Annotated[Path, typer.Option(help="Run directory")] = Path("runs/dev"),
    reference: Annotated[str, typer.Option(help="labels | suggestions")] = "labels",
) -> None:
    rp = RunPaths(run)
    shas = {s for s, _ in split_apks(split)}
    labels, _ = load_eval_labels(
        REPO_ROOT, (REPO_ROOT / "data" / "review" / "ghera_decisions.round2.remapped.csv",)
    )
    labels = [lab for lab in labels if lab["apk_sha256"] in shas and lab["is_vulnerable"]]
    if reference == "suggestions":
        with (REPO_ROOT / "data" / "review" / "tier_review.csv").open(encoding="utf-8-sig") as fh:
            ref = {r["label_id"]: r["suggested_tier"] for r in csv.DictReader(fh)}
    else:
        ref = {lab["label_id"]: lab["reachability_tier"] for lab in labels if lab.get("reachability_tier")}
    agree = total = 0
    confusion: Counter[tuple[str, str]] = Counter()
    for sha in sorted(shas):
        p = rp.apk(sha)
        if not (p.candidates.is_file() and p.reachability.is_file()):
            continue
        cands = store.read_jsonl(p.candidates, "candidate")
        tiers = {r["candidate_id"]: r["tier"] for r in store.read_jsonl(p.reachability, "reachability")}
        res = match([from_candidate(c) for c in cands], [lab for lab in labels if lab["apk_sha256"] == sha])
        for cid, lid in res.tp:
            if lid in ref and cid in tiers:
                total += 1
                agree += ref[lid] == tiers[cid]
                confusion[(ref[lid], tiers[cid])] += 1
    typer.echo(f"reference={reference} matched labels with a reference tier: {total}")
    if total:
        typer.echo(f"tier agreement: {agree}/{total} = {100 * agree / total:.1f}% (target >= 85%)")
        typer.echo("confusion (rows = reference, cols = computed): " + "  ".join(TIERS))
        for a in TIERS:
            typer.echo(f"  {a:8s} " + "  ".join(f"{confusion[(a, b)]:3d}" for b in TIERS))


if __name__ == "__main__":
    typer.run(main)
