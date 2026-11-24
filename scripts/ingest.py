"""Copy raw APKs to data/apks/<sha256>.apk and write data/apk_index.csv (M1).

Run inside Docker: ``make ingest RAW=D:/egavd-data/raw``.
"""

from __future__ import annotations

import logging
import os
from collections import Counter
from pathlib import Path
from typing import Annotated

import typer

from egavd.dataset.ingest import ingest, write_index

log = logging.getLogger("ingest")


def main(
    raw_dir: Annotated[Path | None, typer.Option(help="Raw root ($EGAVD_RAW_DIR or data/raw)")] = None,
    apks_dir: Annotated[Path, typer.Option(help="Content-addressed APK store")] = Path("data/apks"),
    index: Annotated[Path, typer.Option(help="Index CSV to write")] = Path("data/apk_index.csv"),
    no_copy: Annotated[bool, typer.Option("--no-copy", help="Only hash and index; don't copy APKs")] = False,
) -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    raw_dir = raw_dir or Path(os.environ.get("EGAVD_RAW_DIR", "data/raw"))
    res = ingest(raw_dir, apks_dir, copy=not no_copy)
    write_index(index, res.records)
    by_source = Counter(r.source for r in res.records)
    log.info("indexed %d unique APKs -> %s (%s)", len(res.records), index,
             ", ".join(f"{k}={v}" for k, v in sorted(by_source.items())))
    log.info("%d duplicates, %d skipped (non-dataset folders)", len(res.duplicates), len(res.skipped))
    missing = sum(1 for r in res.records if not r.package)
    if missing:
        log.warning("%d APKs without a readable manifest package", missing)


if __name__ == "__main__":
    typer.run(main)
