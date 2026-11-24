"""Draw the human spot-check sample (25%) of AI-reviewed labels and render its review page (M1)."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Annotated

import typer

from egavd import store
from egavd.dataset.apply_review import spotcheck_sample
from egavd.dataset.review import render_spotcheck_html

log = logging.getLogger("spotcheck_sample")


def main(
    labels: Annotated[Path, typer.Option(help="Confirmed labels")] = Path("data/labels.jsonl"),
    out: Annotated[Path, typer.Option(help="Where to write the sampled IDs")] = Path(
        "data/review/spotcheck_ids.txt"),
    fraction: Annotated[float, typer.Option(help="Share of AI-reviewed labels to check")] = 0.25,
    raw_dir: Annotated[Path, typer.Option(help="Raw benchmark sources (for code excerpts)")] = Path(
        "D:/egavd-data/raw"),
    html: Annotated[Path, typer.Option(help="Review page to write")] = Path("data/review/spotcheck.html"),
) -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    labs = store.read_jsonl(labels, "label")
    ids = spotcheck_sample(labs, fraction)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("".join(i + "\n" for i in ids), encoding="utf-8", newline="\n")
    log.info("%d labels sampled for the human spot-check -> %s", len(ids), out)
    html.write_text(render_spotcheck_html(labs, raw_dir, set(ids)), encoding="utf-8")
    log.info("review page -> %s", html)


if __name__ == "__main__":
    typer.run(main)
