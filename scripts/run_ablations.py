"""Run configs/ablations.yaml on a split (subsample for LLM ablations) and write results (M8)."""

from __future__ import annotations

import json
import logging
from datetime import date
from pathlib import Path
from typing import Annotated

import typer

from egavd.cli import split_apks
from egavd.eval.ablations import run_ablations
from egavd.eval.match import load_eval_labels
from egavd.store import REPO_ROOT

DECISIONS = (REPO_ROOT / "data" / "review" / "ghera_decisions.round2.remapped.csv",)


def main(
    split: Annotated[str, typer.Option(help="val (never test)")] = "val",
    run: Annotated[Path, typer.Option(help="Run directory")] = Path("runs/dev"),
    n_sub: Annotated[int, typer.Option(help="Candidates in the LLM-ablation subsample")] = 30,
    only: Annotated[str, typer.Option(help="Comma-separated ablation names (default: all)")] = "",
) -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    if split == "test":
        raise typer.BadParameter("ablations are tuned and reported on val only")
    shas = [s for s, _ in split_apks(split)]
    labels, _ = load_eval_labels(REPO_ROOT, DECISIONS)
    res = run_ablations(
        REPO_ROOT / "configs" / "ablations.yaml",
        run,
        shas,
        labels,
        n_sub,
        [x for x in only.split(",") if x] or None,
    )
    out = REPO_ROOT / "results" / "ablations" / date.today().isoformat()
    out.mkdir(parents=True, exist_ok=True)
    (out / f"ablations_{split}.json").write_text(
        json.dumps(res, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    typer.echo(json.dumps(res, indent=2, sort_keys=True))


if __name__ == "__main__":
    typer.run(main)
