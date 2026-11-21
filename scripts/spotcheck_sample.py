"""Draw the human spot-check sample (25%) from AI-reviewed labels in data/labels.jsonl (M1)."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Annotated

import typer

from egavd import store
from egavd.dataset.apply_review import spotcheck_sample

log = logging.getLogger("spotcheck_sample")


def main(
    labels: Annotated[Path, typer.Option(help="Confirmed labels")] = Path("data/labels.jsonl"),
    out: Annotated[Path, typer.Option(help="Where to write the sampled IDs")] = Path(
        "data/review/spotcheck_ids.txt"),
    fraction: Annotated[float, typer.Option(help="Share of AI-reviewed labels to check")] = 0.25,
) -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    ids = spotcheck_sample(store.read_jsonl(labels, "label"), fraction)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("".join(i + "\n" for i in ids), encoding="utf-8", newline="\n")
    log.info("%d labels sampled for the human spot-check -> %s", len(ids), out)


if __name__ == "__main__":
    typer.run(main)
