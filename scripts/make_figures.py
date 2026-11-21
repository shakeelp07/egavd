"""results -> paper/figures/*.pdf: per-class F1 and tier confusion (M9)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from egavd.store import REPO_ROOT


def main(
    split: Annotated[str, typer.Option(help="val | test")] = "val",
    out: Annotated[Path, typer.Option(help="Output directory")] = REPO_ROOT / "paper" / "figures",
) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    files = sorted((REPO_ROOT / "results").glob(f"*/*/metrics_{split}.json"))
    if not files:
        raise typer.BadParameter("run `egavd eval` first")
    r = json.loads(files[-1].read_text(encoding="utf-8"))
    out.mkdir(parents=True, exist_ok=True)
    systems = list(r["systems"])
    classes = sorted({c for s in r["systems"].values() for c in s["per_class"]})
    fig, ax = plt.subplots(figsize=(8, 3.2))
    width = 0.8 / max(1, len(systems))
    for i, name in enumerate(systems):
        vals = [r["systems"][name]["per_class"].get(c, {}).get("f1", 0) for c in classes]
        ax.bar([x + i * width for x in range(len(classes))], vals, width, label=name)
    ax.set_xticks(
        [x + width * (len(systems) - 1) / 2 for x in range(len(classes))],
        classes,
        rotation=35,
        ha="right",
        fontsize=8,
    )
    ax.set_ylabel("F1")
    ax.set_ylim(0, 1)
    ax.legend(fontsize=8, frameon=False)
    fig.tight_layout()
    fig.savefig(out / f"per_class_f1_{split}.pdf")
    conf = r["reachability"]["deterministic"]["confusion"]
    tiers = ["T1", "T2", "T3", "UNKNOWN"]
    if conf:
        fig2, ax2 = plt.subplots(figsize=(3.6, 3.2))
        grid = [[conf.get(a, {}).get(b, 0) for b in tiers] for a in tiers]
        ax2.imshow(grid, cmap="Greys")
        ax2.set_xticks(range(4), tiers)
        ax2.set_yticks(range(4), tiers)
        ax2.set_xlabel("computed")
        ax2.set_ylabel("reference")
        for i in range(4):
            for j in range(4):
                ax2.text(j, i, str(grid[i][j]), ha="center", va="center", color="tab:red")
        fig2.tight_layout()
        fig2.savefig(out / f"tier_confusion_{split}.pdf")
    typer.echo(f"figures from {files[-1]} -> {out}")


if __name__ == "__main__":
    typer.run(main)
