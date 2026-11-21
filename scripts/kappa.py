"""Cohen's kappa between two raters (M8 manual review of F-Droid findings).

Input: two CSV files with columns `finding_id,decision` (decision: tp | fp | unsure); rows are matched by id.
"""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Annotated

import typer


def read(path: Path) -> dict[str, str]:
    with path.open(encoding="utf-8-sig", newline="") as fh:
        return {
            r["finding_id"].strip(): r["decision"].strip().lower()
            for r in csv.DictReader(fh)
            if r.get("finding_id")
        }


def kappa(a: list[str], b: list[str]) -> float:
    from sklearn.metrics import cohen_kappa_score

    return float(cohen_kappa_score(a, b))


def main(rater1: Annotated[Path, typer.Argument()], rater2: Annotated[Path, typer.Argument()]) -> None:
    r1, r2 = read(rater1), read(rater2)
    ids = sorted(set(r1) & set(r2))
    if not ids:
        raise typer.BadParameter("no finding ids in common")
    a, b = [r1[i] for i in ids], [r2[i] for i in ids]
    agree = sum(x == y for x, y in zip(a, b, strict=True))
    typer.echo(f"items={len(ids)} raw agreement={agree / len(ids):.3f} cohen_kappa={kappa(a, b):.3f}")
    only = sorted(set(r1) ^ set(r2))
    if only:
        typer.echo(f"{len(only)} ids rated by only one rater were ignored")


if __name__ == "__main__":
    typer.run(main)
