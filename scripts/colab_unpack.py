"""Copy judgements produced in the GPU notebook back into the local run directory.

Takes the ``egavd_judgements.zip`` the notebook writes (``<sha>/judgements/*.json``, ``<sha>/status.json``,
``<sha>/slices/*.json`` for group members) and extracts it over the run. Every judgement is schema-validated
before anything is written; then run verify/report/eval locally as usual.

    python scripts/colab_unpack.py --zip egavd_judgements.zip --run D:/egavd-data/runs/m2_qwen14b
"""

from __future__ import annotations

import argparse
import json
import logging
import zipfile
from pathlib import Path, PurePosixPath

from egavd import store

log = logging.getLogger("colab_unpack")
ALLOWED_DIRS = ("judgements", "slices")


def safe_member(name: str) -> bool:
    """Only <64-hex sha>/status.json or <sha>/{judgements,slices}/<file>.json (no traversal)."""
    p = PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts or not p.parts or len(p.parts[0]) != 64:
        return False
    if len(p.parts) == 2:
        return p.parts[1] == "status.json"
    return len(p.parts) == 3 and p.parts[1] in ALLOWED_DIRS and p.suffix == ".json"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--zip", type=Path, required=True)
    ap.add_argument("--run", type=Path, required=True)
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    with zipfile.ZipFile(args.zip) as z:
        names = [n for n in z.namelist() if not n.endswith("/")]
        bad = [n for n in names if not safe_member(n)]
        if bad:
            raise SystemExit(f"unexpected entries in zip (refusing): {bad[:5]}")
        kinds = {"judgements": "judgement", "slices": "slice"}
        for n in names:  # validate everything first, write nothing on failure
            parts = PurePosixPath(n).parts
            if len(parts) == 3:
                store.validate(json.loads(z.read(n)), kinds[parts[1]])
        for n in names:
            dest = args.run / n
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(z.read(n))
    log.info("extracted %d files into %s", len(names), args.run)


if __name__ == "__main__":
    main()
