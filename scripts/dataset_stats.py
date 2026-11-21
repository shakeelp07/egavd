"""Print dataset statistics; --check enforces the M1 acceptance (exit 1 on failure)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from egavd import store
from egavd.config import load_config
from egavd.dataset.ingest import read_index
from egavd.dataset.labels import validate_labels
from egavd.dataset.splits import read_splits
from egavd.dataset.stats import compute, render


def main(
    labels: Annotated[Path, typer.Option(help="Labels to report on")] = Path("data/labels.jsonl"),
    index: Annotated[Path, typer.Option(help="APK index CSV")] = Path("data/apk_index.csv"),
    config: Annotated[Path, typer.Option(help="Config with the class list")] = Path("configs/default.yaml"),
    split_dir: Annotated[Path, typer.Option(help="Split directory")] = Path("data/splits"),
    check: Annotated[bool, typer.Option(help="Exit 1 unless the M1 acceptance holds")] = False,
) -> None:
    records = read_index(index)
    rep = validate_labels(labels, {r.sha256: r for r in records}, load_config(config).classes, strict=True)
    labs = store.read_jsonl(labels, "label") if labels.is_file() else []
    st = compute(labs, records, read_splits(split_dir), validation_errors=len(rep.errors))
    typer.echo(render(st))
    if check and st.failures:
        raise typer.Exit(1)


if __name__ == "__main__":
    typer.run(main)
