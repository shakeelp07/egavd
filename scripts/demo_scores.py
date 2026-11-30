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

from val_analysis import confusion, merge

from egavd.eval import runner
from egavd.eval.match import load_eval_labels
from egavd.eval.runner import evaluate
from egavd.store import REPO_ROOT, RunPaths

log = logging.getLogger("demo_scores")
SYSTEMS = ("ALL", "B2", "B3", "OURS")


def merged_scores(run: Path, shas: list[str]) -> dict[str, Any]:
    """Per system, raw and with duplicate reports merged (same APK, class, method and component)."""
    keep = set(shas)
    labels = [x for x in load_eval_labels(REPO_ROOT)[0] if x["apk_sha256"] in keep]
    data = [runner._apk_data(RunPaths(run), s) for s in shas]
    pool = [c for d in data for c in d["cands"]]
    rep = {r["finding"]["candidate_id"] for d in data for r in d["verified"]
           if r["finding"]["verdict"] == "vulnerable"}
    systems = {
        "ALL": pool,
        "B2": [c for c in pool if c["producer"] in ("flowdroid", "manifest_rules")],
        "B3": [c for c in pool if c["producer"] == "semgrep"],
        "OURS": [c for c in pool if c["candidate_id"] in rep],
    }
    small = merge(pool)
    return {k: {"raw": confusion(v, pool, labels), "merged": confusion(merge(v), small, labels),
                "merged_predictions": len(merge(v))} for k, v in systems.items()}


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
        "merged": merged_scores(run, shas) if ours else None,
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
    # and only fully judged ones, so that every system is scored on the same APKs
    ok = [s for s in a.shas if sum(out["per_apk"][s].get("labels", {}).values())
          and "OURS" in out["per_apk"][s]["systems"]]
    if ok:
        out["overall"] = card(a.run, ok)
    a.json.write_text(json.dumps(out, indent=2, sort_keys=True), encoding="utf-8")
    log.info("%d APKs, %d fully judged with an answer key -> %s", len(a.shas), len(ok), a.json)


if __name__ == "__main__":
    main()
