"""M2 acceptance: share of dataset APKs with a complete artifact store (target >= 95%)."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Annotated

import typer

from egavd.dataset.ingest import read_index
from egavd.extract.pipeline import read_status
from egavd.store import REPO_ROOT, RunPaths


def main(run: Annotated[Path, typer.Option(help="Run directory")] = Path("runs/dev")) -> None:
    rp = RunPaths(run)
    recs = read_index(REPO_ROOT / "data" / "apk_index.csv")
    done = 0
    missing = 0
    reasons: Counter[str] = Counter()
    obf = 0
    for r in recs:
        st = read_status(rp.apk(r.sha256))
        if st is None:
            missing += 1
            continue
        if st["complete"]:
            done += 1
        else:
            bad = [k for k in ("apktool", "jadx", "androguard") if not st["stages"].get(k, {}).get("usable")]
            reasons[",".join(bad)] += 1
        obf += bool(st.get("obfuscation_suspected"))
    n = len(recs)
    typer.echo(f"complete: {done}/{n} = {100 * done / n:.1f}% (target >= 95%); not yet run: {missing}; "
               f"incomplete by failed stage: {dict(reasons)}; obfuscation suspected: {obf}")


if __name__ == "__main__":
    typer.run(main)
