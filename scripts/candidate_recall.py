"""Candidate recall on a split (M3 acceptance: >= 85% on val).

Labels: confirmed + unreviewed drafts (docs/DECISIONS.md). Matching: egavd/eval/match.py.
"""

from __future__ import annotations

import logging
from collections import Counter
from pathlib import Path
from typing import Annotated

import typer

from egavd import store
from egavd.cli import split_apks
from egavd.eval.match import from_candidate, load_eval_labels, match
from egavd.store import REPO_ROOT, RunPaths

log = logging.getLogger("candidate_recall")
DECISIONS = (REPO_ROOT / "data" / "review" / "ghera_decisions.round2.remapped.csv",)


def main(
    split: Annotated[str, typer.Option(help="train | val (test only for the final run)")] = "val",
    run: Annotated[Path, typer.Option(help="Run directory with candidates")] = Path("runs/dev"),
    show_misses: Annotated[int, typer.Option(help="Print up to N missed labels")] = 40,
) -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    rp = RunPaths(run)
    shas = {s for s, _ in split_apks(split)}
    labels, counts = load_eval_labels(REPO_ROOT, DECISIONS)
    labels = [lab for lab in labels if lab["apk_sha256"] in shas and lab["is_vulnerable"]]
    missing_runs = sorted(
        {lab["apk_sha256"] for lab in labels if not rp.apk(lab["apk_sha256"]).candidates.is_file()}
    )
    preds = []
    for sha in sorted(shas):
        f = rp.apk(sha).candidates
        if f.is_file():
            preds += [from_candidate(c) for c in store.read_jsonl(f, "candidate")]
    res = match(preds, labels)
    hit = {lid for _, lid in res.tp}
    per_class: dict[str, Counter[str]] = {}
    for lab in labels:
        per_class.setdefault(lab["class_id"], Counter())["hit" if lab["label_id"] in hit else "miss"] += 1
    total = len(labels)
    typer.echo(
        f"split={split} labels={total} (provenance of all eval labels: {counts}); "
        f"APKs without candidates: {len(missing_runs)}; candidates={len(preds)}"
    )
    for cls, c in sorted(per_class.items()):
        n = c["hit"] + c["miss"]
        typer.echo(f"  {cls:20s} {c['hit']:4d}/{n:<4d} {100 * c['hit'] / n:5.1f}%")
    recall = len(hit) / total if total else 0.0
    typer.echo(f"candidate recall: {len(hit)}/{total} = {100 * recall:.1f}% (target >= 85%)")
    by_id = {lab["label_id"]: lab for lab in labels}
    for lid in res.fn[:show_misses]:
        lab = by_id[lid]
        typer.echo(
            f"  MISS {lid} {lab['class_id']} {lab.get('component') or ''} {lab.get('method_signature') or ''}"
        )


if __name__ == "__main__":
    typer.run(main)
