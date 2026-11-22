"""Pack everything the LLM judge stage needs into one zip for a GPU notebook (colab/egavd_judge.ipynb).

The zip holds the committed repo (``git archive HEAD``) plus, per APK of the run, only the judge inputs:
``status.json``, ``candidates.jsonl`` and ``slices/``. Decompiled sources stay local, so verify/report/eval
run on this machine after the judgements come back (``scripts/colab_unpack.py``). No APK is included.

    python scripts/colab_bundle.py --run D:/egavd-data/runs/m2_qwen14b \\
        --out D:/egavd-data/colab/egavd_colab.zip
"""

from __future__ import annotations

import argparse
import io
import logging
import subprocess
import zipfile
from pathlib import Path

log = logging.getLogger("colab_bundle")
JUDGE_INPUTS = ("status.json", "candidates.jsonl")


def judge_input_files(run: Path) -> list[Path]:
    """Sorted judge-input files of every APK directory in ``run`` (stable zip order)."""
    files: list[Path] = []
    for apk in sorted(p for p in run.iterdir() if p.is_dir() and len(p.name) == 64):
        files += [apk / n for n in JUDGE_INPUTS if (apk / n).is_file()]
        if (apk / "slices").is_dir():
            files += sorted((apk / "slices").glob("*.json"))
    return files


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    repo = Path(__file__).resolve().parents[1]
    if subprocess.run(["git", "status", "--porcelain"], cwd=repo, capture_output=True, text=True,
                      timeout=60, check=True).stdout.strip():
        log.warning("working tree has uncommitted changes; the bundle contains HEAD only")
    head = subprocess.run(["git", "archive", "--format=zip", "--prefix=egavd/", "HEAD"], cwd=repo,
                          capture_output=True, timeout=300, check=True).stdout
    args.out.parent.mkdir(parents=True, exist_ok=True)
    files = judge_input_files(args.run)
    with zipfile.ZipFile(args.out, "w", zipfile.ZIP_DEFLATED) as z:
        with zipfile.ZipFile(io.BytesIO(head)) as src:
            for info in src.infolist():
                z.writestr(info, src.read(info))
        for f in files:
            z.write(f, "run/" + f.relative_to(args.run).as_posix())
    log.info("wrote %s (%d run files, %.1f MB)", args.out, len(files), args.out.stat().st_size / 1e6)


if __name__ == "__main__":
    main()
