"""Apply the human spot-check (spotcheck_decisions.csv from data/review/spotcheck.html) to data/labels.jsonl.

Agreed labels become review_method ai_spotchecked; disagreements are listed for correction. The agreement
rate is written to data/review/spotcheck_result.json (M1).
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Annotated

import typer

from egavd import store
from egavd.dataset.apply_review import apply_spotcheck, read_decisions

log = logging.getLogger("apply_spotcheck")


def main(
    decisions: Annotated[Path, typer.Option(help="spotcheck_decisions.csv downloaded from the page")],
    by: Annotated[str, typer.Option(help="Your initials (the human who did the spot-check)")],
    labels: Annotated[Path, typer.Option(help="Confirmed labels (updated)")] = Path("data/labels.jsonl"),
    sample: Annotated[Path, typer.Option(help="Sampled label ids")] = Path("data/review/spotcheck_ids.txt"),
    result: Annotated[Path, typer.Option(help="Summary output")] = Path("data/review/spotcheck_result.json"),
) -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    ids = [x.strip() for x in sample.read_text(encoding="utf-8").split() if x.strip()]
    new, summary = apply_spotcheck(store.read_jsonl(labels, "label"), read_decisions(decisions), ids, by)
    store.write_jsonl(labels, new, "label")
    result.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    log.info("agreed %d of %d decided (rate %s); %d undecided; summary -> %s", summary["agreed"],
             summary["decided"], summary["agreement_rate"], len(summary["undecided"]), result)
    for d in summary["disagreements"]:
        log.warning("disagreement %s: %s %s", d["label_id"], d["decision"], d["comment"])


if __name__ == "__main__":
    typer.run(main)
