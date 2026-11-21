"""Draft labels for review (M1). Run inside Docker: it parses APKs.

--source ghera      -> data/labels.draft.jsonl and data/review/ghera_review.{csv,html}, ghera_misses.txt
--source droidbench -> data/labels.draft.droidbench.jsonl and data/review/droidbench_*
Drafts are schema-valid with confirmed=false. Decide on the HTML page and export the decisions CSV.
"""

from __future__ import annotations

import csv
import io
import logging
import os
from pathlib import Path
from typing import Annotated

import typer

from egavd import store
from egavd.config import load_config
from egavd.dataset.ingest import ApkRecord, read_index
from egavd.dataset.labels import validate_labels
from egavd.dataset.prefill import (
    REVIEW_COLUMNS,
    ApkView,
    PrefillResult,
    coverage_errors,
    ghera_benchmarks,
    load_apk_view,
    load_ghera_map,
    prefill_ghera,
)
from egavd.dataset.prefill_droidbench import prefill_droidbench, prefill_iccbench
from egavd.dataset.prefill_insecurebank import load_insecurebank_map, prefill_insecurebank
from egavd.dataset.review import render_review_html

log = logging.getLogger("prefill_labels")
SOURCES = ("ghera", "droidbench", "iccbench", "insecurebank")


def main(
    source: Annotated[str, typer.Option(help="ghera | droidbench | iccbench | insecurebank")] = "ghera",
    raw_dir: Annotated[Path | None, typer.Option(help="Raw root ($EGAVD_RAW_DIR or data/raw)")] = None,
    apks_dir: Annotated[Path, typer.Option(help="Content-addressed APK store")] = Path("data/apks"),
    index: Annotated[Path, typer.Option(help="APK index CSV")] = Path("data/apk_index.csv"),
    gmap: Annotated[Path, typer.Option("--map", help="Class map")] = Path("data/prefill/ghera_map.yaml"),
    config: Annotated[Path, typer.Option(help="Config with the class list")] = Path("configs/default.yaml"),
    out: Annotated[Path | None, typer.Option(help="Draft labels JSONL (default per source)")] = None,
    review_dir: Annotated[Path, typer.Option(help="Where review files go")] = Path("data/review"),
    previous: Annotated[Path | None, typer.Option(help="Earlier review CSV to carry comments from")] = None,
    only_ids: Annotated[Path | None, typer.Option(help="Also write a page for just these label IDs")] = None,
    page_name: Annotated[str, typer.Option(help="Base name for the --only-ids page")] = "subset",
) -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    if source not in SOURCES:
        raise typer.BadParameter(f"--source must be one of {SOURCES}")
    raw = raw_dir or Path(os.environ.get("EGAVD_RAW_DIR", "data/raw"))
    out = out or Path("data/labels.draft.jsonl" if source == "ghera" else f"data/labels.draft.{source}.jsonl")
    classes = load_config(config).classes
    records = read_index(index)

    def loader(a: ApkRecord) -> ApkView:
        return load_apk_view(apks_dir / f"{a.sha256}.apk")

    res: PrefillResult
    if source == "ghera":
        ghera_map = load_ghera_map(gmap, classes)
        problems = coverage_errors(ghera_map, ghera_benchmarks(raw))
        for p in problems:
            log.error("%s", p)
        if problems:
            raise typer.Exit(1)
        res = prefill_ghera(raw, records, ghera_map, loader)
    elif source == "insecurebank":
        imap = load_insecurebank_map(Path("data/prefill/insecurebank_map.yaml"), classes)
        res = prefill_insecurebank(raw, records, imap, loader)
    else:
        fn = prefill_droidbench if source == "droidbench" else prefill_iccbench
        res, categories = fn(raw, records, loader)
        log.info("commented leak sinks by category in leaking apps: %s",
                 ", ".join(f"{k}={v}" for k, v in categories.most_common()))
    store.write_jsonl(out, res.labels, "label")

    if previous is not None:
        with previous.open(encoding="utf-8-sig", newline="") as fh:
            prev = {r["label_id"]: r for r in csv.DictReader(fh)}
        for row in res.review:
            old_row = prev.get(row["label_id"])
            if old_row and old_row.get("location") == row["location"]:
                row["round1_decision"] = old_row.get("decision", "")
                row["round1_comment"] = old_row.get("comment", "")

    review_dir.mkdir(parents=True, exist_ok=True)
    title = f"{source.capitalize()} label review"
    page = render_review_html(raw, res, title=title, download=f"{source}_decisions.csv")
    (review_dir / f"{source}_review.html").write_text(page, encoding="utf-8", newline="\n")
    if only_ids is not None:
        ids = {x.strip() for x in only_ids.read_text(encoding="utf-8").split() if x.strip()}
        sub = render_review_html(raw, res, title=f"{source.capitalize()} {page_name.replace('_', ' ')}",
                                 only=ids, download=f"{source}_{page_name}_decisions.csv")
        (review_dir / f"{source}_{page_name}.html").write_text(sub, encoding="utf-8", newline="\n")
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=REVIEW_COLUMNS, lineterminator="\n")
    w.writeheader()
    w.writerows(res.review)
    # BOM so Excel opens it as UTF-8
    (review_dir / f"{source}_review.csv").write_text("﻿" + buf.getvalue(), encoding="utf-8", newline="")
    misses = review_dir / f"{source}_misses.txt"
    misses.write_text("".join(m + "\n" for m in res.misses), encoding="utf-8", newline="\n")

    rep = validate_labels(out, {r.sha256: r for r in records}, classes)
    for e in rep.errors:
        log.error("%s", e)
    counts = rep.counts()
    log.info("%s: %d draft labels (%d vulnerable, %d secure); %d misses -> %s", source, len(res.labels),
             sum(counts["vulnerable"].values()), sum(counts["secure"].values()), len(res.misses), misses)
    if not rep.ok:
        raise typer.Exit(1)


if __name__ == "__main__":
    typer.run(main)
