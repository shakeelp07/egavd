"""Per-APK scorecards for the live demo (colab/egavd_live_demo.ipynb): ALL, B2, B3 and OURS per scanned APK.

Uses ``egavd.eval.runner.evaluate`` on one APK at a time, then on all of them together, so the numbers are
computed exactly as in the paper's tables. An APK without labels in ``data/labels.jsonl`` (e.g. a real app)
gets counts only: precision, recall and F1 need labels. Demo output only; it never enters the evaluation.

    python scripts/demo_scores.py --run /content/runs/demo --json /content/scores.json SHA [SHA ...]
"""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path
from typing import Any

from egavd.eval.runner import evaluate
from egavd.store import REPO_ROOT

log = logging.getLogger("demo_scores")
SYSTEMS = ("ALL", "B2", "B3", "OURS")


def card(run: Path, shas: list[str]) -> dict[str, Any]:
    """Labels and per-system detection metrics for ``shas`` (OURS only where every candidate was judged)."""
    r = evaluate(run, shas, "demo")
    rows = {}
    for system in SYSTEMS:
        m = r["judged_subset"].get(system) or r["systems"].get(system)
        if m is None:
            continue
        rows[system] = {
            "predictions": m["predictions"],
            "tp": m["micro"]["tp"], "fp": m["micro"]["fp"], "fn": m["micro"]["fn"],
            "P": m["micro"]["precision"], "R": m["micro"]["recall"], "F1": m["micro"]["f1"],
            "macro_F1": m["macro"]["f1"], "FPR_secure_twins": m["fpr_secure_twins"],
        }
    ours = r["judged_subset"].get("OURS") or {}
    return {
        "labels": r["labels"],
        "apks": r["apks"],
        "systems": rows,
        "faithfulness": ours.get("faithfulness"),
    }


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run", type=Path, required=True)
    ap.add_argument("--json", type=Path, required=True)
    ap.add_argument("shas", nargs="+")
    a = ap.parse_args()
    out: dict[str, Any] = {"per_apk": {}, "overall": None}
    test = set((REPO_ROOT / "data/splits/test.txt").read_text(encoding="utf-8").split())
    for sha in a.shas:
        if sha in test:  # golden rule 5
            out["per_apk"][sha] = {"error": "frozen test split: not scored"}
            continue
        try:
            out["per_apk"][sha] = card(a.run, [sha])
        except Exception as exc:  # golden rule 6: one APK never stops the others
            log.exception("%s: scoring failed", sha[:12])
            out["per_apk"][sha] = {"error": f"{type(exc).__name__}: {exc}"}
    # only labelled APKs enter the total: alarms on an app without an answer key are not known to be wrong
    ok = [s for s in a.shas if sum(out["per_apk"][s].get("labels", {}).values())]
    if ok:
        out["overall"] = card(a.run, ok)
    a.json.write_text(json.dumps(out, indent=2, sort_keys=True), encoding="utf-8")
    log.info("%d APKs, %d with an answer key -> %s", len(a.shas), len(ok), a.json)


if __name__ == "__main__":
    main()
