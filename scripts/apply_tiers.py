"""Apply reachability-tier decisions (from tier_review.html's "Download decisions") to every label file."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Annotated

import typer

from egavd import store
from egavd.dataset.apply_review import apply_tiers, read_tier_decisions

log = logging.getLogger("apply_tiers")
LABEL_FILES = ("data/labels.draft.jsonl", "data/labels.draft.droidbench.jsonl",
               "data/labels.draft.iccbench.jsonl", "data/labels.draft.insecurebank.jsonl",
               "data/labels.jsonl")


def main(
    decisions: Annotated[Path, typer.Option(help="tier_decisions.csv downloaded from tier_review.html")],
    by: Annotated[str, typer.Option(help="Who decided: initials, or ai:<model>")],
) -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    dec = read_tier_decisions(decisions)
    seen: set[str] = set()
    for name in LABEL_FILES:
        f = Path(name)
        if not f.is_file():
            continue
        labels, n = apply_tiers(store.read_jsonl(f, "label"), dec, by)
        store.write_jsonl(f, labels, "label")
        seen |= {lab["label_id"] for lab in labels}
        log.info("%s: %d tiers set", f, n)
    for lid in sorted(set(dec) - seen):
        log.warning("decision for unknown label %s ignored", lid)


if __name__ == "__main__":
    typer.run(main)
