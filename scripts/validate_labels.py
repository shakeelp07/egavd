"""Validate data/labels.jsonl (M1). Exit 1 on any error; --strict also fails on warnings."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Annotated

import typer

from egavd.config import load_config
from egavd.dataset.ingest import read_index
from egavd.dataset.labels import validate_labels

log = logging.getLogger("validate_labels")


def main(
    labels: Annotated[Path, typer.Option(help="Labels JSONL")] = Path("data/labels.jsonl"),
    index: Annotated[Path, typer.Option(help="APK index CSV")] = Path("data/apk_index.csv"),
    config: Annotated[Path, typer.Option(help="Config with the class list")] = Path("configs/default.yaml"),
    strict: Annotated[bool, typer.Option(help="Treat warnings (unconfirmed, no tier) as errors")] = False,
    max_issues: Annotated[int, typer.Option(help="Print at most this many issues of each kind")] = 50,
) -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    if not labels.is_file():
        log.error("labels file not found: %s", labels)
        raise typer.Exit(1)
    apks = {r.sha256: r for r in read_index(index)}
    rep = validate_labels(labels, apks, load_config(config).classes, strict=strict)
    for kind, issues in (("warning", rep.warnings), ("error", rep.errors)):
        for issue in issues[:max_issues]:
            (log.warning if kind == "warning" else log.error)("%s", issue)
        if len(issues) > max_issues:
            log.info("... %d more %ss", len(issues) - max_issues, kind)
    counts = rep.counts()
    log.info("%d valid labels: %d vulnerable, %d secure-twin; %d errors, %d warnings", len(rep.labels),
             sum(counts["vulnerable"].values()), sum(counts["secure"].values()), len(rep.errors),
             len(rep.warnings))
    if not rep.ok:
        raise typer.Exit(1)


if __name__ == "__main__":
    typer.run(main)
