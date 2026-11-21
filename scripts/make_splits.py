"""Family-based, class-stratified 60/20/20 splits (M1). Dry run by default; --write freezes them.

Golden rule 5: an existing data/splits/test.txt is never replaced. Record the printed sha256 in DECISIONS.md.
"""

from __future__ import annotations

import logging
from collections import Counter
from pathlib import Path
from typing import Annotated

import typer

from egavd import store
from egavd.config import load_config
from egavd.dataset.ingest import read_index
from egavd.dataset.splits import SPLITS, make_splits, write_splits

log = logging.getLogger("make_splits")
DRAFTS = ("data/labels.draft.jsonl", "data/labels.draft.droidbench.jsonl", "data/labels.draft.iccbench.jsonl",
          "data/labels.draft.insecurebank.jsonl")


def main(
    labels: Annotated[Path, typer.Option(help="Confirmed labels")] = Path("data/labels.jsonl"),
    include_drafts: Annotated[bool, typer.Option(help="Also use unconfirmed drafts (preview only)")] = False,
    index: Annotated[Path, typer.Option(help="APK index CSV")] = Path("data/apk_index.csv"),
    config: Annotated[Path, typer.Option(help="Config (run.seed)")] = Path("configs/default.yaml"),
    out_dir: Annotated[Path, typer.Option(help="Split directory")] = Path("data/splits"),
    write: Annotated[bool, typer.Option(help="Write (freeze) the split files")] = False,
) -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    if write and include_drafts:
        raise typer.BadParameter("splits are frozen from confirmed labels only; drop --include-drafts")
    by_id = {}
    for f in ([Path(d) for d in DRAFTS] if include_drafts else []) + [labels]:
        if f.is_file():
            by_id.update({lab["label_id"]: lab for lab in store.read_jsonl(f, "label")})
    labs = list(by_id.values())
    records = read_index(index)
    seed = load_config(config).run.seed
    splits, assignment = make_splits(labs, records, seed)
    split_of = {sha: s for s, shas in splits.items() for sha in shas}
    for s in SPLITS:
        vul = Counter(lab["class_id"] for lab in labs
                      if lab["is_vulnerable"] and split_of.get(lab["apk_sha256"]) == s)
        fams = sum(1 for v in assignment.values() if v == s)
        log.info("%-5s %3d APKs, %3d families, %3d vulnerable labels: %s", s, len(splits[s]), fams,
                 sum(vul.values()), dict(sorted(vul.items())))
    if write:
        digest = write_splits(out_dir, splits)
        log.info("wrote %s; sha256(test.txt) = %s  <- record this in docs/DECISIONS.md", out_dir, digest)
    else:
        log.info("dry run (seed %d); nothing written. Use --write to freeze.", seed)


if __name__ == "__main__":
    typer.run(main)
