"""Apply review decisions (from the review page's "Download decisions") to data/labels.jsonl (M1)."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Annotated

import typer

from egavd import store
from egavd.config import load_config
from egavd.dataset.apply_review import apply_review, read_decisions
from egavd.dataset.ingest import read_index
from egavd.dataset.labels import validate_labels

log = logging.getLogger("apply_review")


def main(
    decisions: Annotated[Path, typer.Option(help="ghera_decisions.csv downloaded from the review page")],
    by: Annotated[str, typer.Option(help="Human reviewer's initials, or the model name with --method ai")],
    method: Annotated[str, typer.Option(help="human | ai | ai_spotchecked")] = "human",
    drafts: Annotated[Path, typer.Option(help="Draft labels")] = Path("data/labels.draft.jsonl"),
    labels: Annotated[Path, typer.Option(help="Confirmed labels (updated)")] = Path("data/labels.jsonl"),
    index: Annotated[Path, typer.Option(help="APK index CSV")] = Path("data/apk_index.csv"),
    config: Annotated[Path, typer.Option(help="Config with the class list")] = Path("configs/default.yaml"),
) -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    existing = store.read_jsonl(labels, "label") if labels.is_file() else []
    res = apply_review(store.read_jsonl(drafts, "label"), read_decisions(decisions), by, existing,
                       method)
    store.write_jsonl(labels, res.labels, "label")
    for lid, comment in res.to_fix:
        log.warning("needs fixing: %s: %s", lid, comment or "(no comment)")
    for lid in res.unknown:
        log.warning("decision for unknown label %s ignored", lid)
    rep = validate_labels(labels, {r.sha256: r for r in read_index(index)}, load_config(config).classes)
    for e in rep.errors:
        log.error("%s", e)
    log.info("confirmed %d, dropped %d, to fix %d, undecided %d -> %s now has %d labels",
             len(res.confirmed), len(res.dropped), len(res.to_fix), len(res.undecided), labels,
             len(res.labels))
    if not rep.ok:
        raise typer.Exit(1)


if __name__ == "__main__":
    typer.run(main)
