"""Compare OURS from two runs (e.g. 7B vs 14B judge) on the APKs both runs judged fully.

Reads only run artifacts (verified findings, candidates) and the eval labels; no LLM calls. For each split it
restricts both runs to the same fully judged APKs, scores detection with ``egavd.eval.metrics.detection`` and
runs an exact McNemar test on per-label hits (vulnerable labels only).

Usage:
    python scripts/compare_models.py --run-a D:/egavd-data/runs/m2 --name-a 7B \
        --run-b D:/egavd-data/runs/m2_qwen14b --name-b 14B --out results/qwen14b/<date>/compare_7b_14b.json
"""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path
from typing import Any

from egavd.cli import split_apks
from egavd.eval import runner
from egavd.eval.ablations import mcnemar
from egavd.eval.match import Pred, from_candidate, load_eval_labels
from egavd.eval.metrics import detection
from egavd.store import REPO_ROOT, RunPaths

log = logging.getLogger("compare_models")
SPLITS = (("val", "val"), ("test", "test_sub"))


def fully_judged(run_root: Path, shas: list[str]) -> list[str]:
    """APKs with usable candidates whose candidates were all judged (or that have none)."""
    run = RunPaths(run_root)
    out = []
    for s in shas:
        d = runner._apk_data(run, s)
        if not (d["status"] and d["status"]["stages"].get("candidates", {}).get("usable")):
            continue
        if not d["cands"] or d["judged"] == len(d["cands"]):
            out.append(s)
    return out


def ours_preds(run_root: Path, shas: list[str]) -> list[Pred]:
    """Verified 'vulnerable' findings as predictions (same construction as egavd.eval.runner)."""
    run = RunPaths(run_root)
    preds: list[Pred] = []
    for s in shas:
        d = runner._apk_data(run, s)
        by_id = {c["candidate_id"]: c for c in d["cands"]}
        for rec in d["verified"]:
            f = rec["finding"]
            if f["verdict"] == "vulnerable" and f["candidate_id"] in by_id:
                b = from_candidate(by_id[f["candidate_id"]])
                preds.append(
                    Pred(b.pred_id, b.apk_sha256, b.class_id, b.method, b.component, b.sink_api,
                         float(f["confidence"]))
                )
    return preds


def compare(run_a: Path, run_b: Path, name_a: str, name_b: str) -> dict[str, Any]:
    labels_all, _ = load_eval_labels(REPO_ROOT)
    out: dict[str, Any] = {}
    for split, apk_split in SPLITS:
        shas = [s for s, _ in split_apks(apk_split)]
        common = sorted(set(fully_judged(run_a, shas)) & set(fully_judged(run_b, shas)))
        cset = set(common)
        labs = [lab for lab in labels_all if lab["apk_sha256"] in cset]
        entry: dict[str, Any] = {"apks": len(common), "apk_split": apk_split}
        hits: dict[str, set[str]] = {}
        for name, root in ((name_a, run_a), (name_b, run_b)):
            preds = ours_preds(root, common)
            det = detection(preds, labs)
            hits[name] = {lid for _, lid in det["matches"]}
            entry[name] = {k: v for k, v in det.items() if k not in ("matches", "per_class")} | {
                "predictions": len(preds)
            }
        vul = [lab["label_id"] for lab in labs if lab["is_vulnerable"]]
        entry["vulnerable_labels"] = len(vul)
        entry["mcnemar"] = mcnemar(hits[name_a], hits[name_b], vul) | {"a": name_a, "b": name_b}
        out[split] = entry
    return out


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run-a", type=Path, required=True)
    ap.add_argument("--run-b", type=Path, required=True)
    ap.add_argument("--name-a", default="A")
    ap.add_argument("--name-b", default="B")
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    res = compare(a.run_a, a.run_b, a.name_a, a.name_b)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(res, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    log.info("wrote %s", a.out)
    for split, e in res.items():
        log.info("%s (%d APKs, %d vulnerable labels): %s", split, e["apks"], e["vulnerable_labels"],
                 e["mcnemar"])
        for name in (a.name_a, a.name_b):
            m = e[name]["micro"]
            log.info("  %s P %.2f R %.2f F1 %.2f FPR twins %.2f", name, m["precision"], m["recall"], m["f1"],
                     e[name]["fpr_secure_twins"])


if __name__ == "__main__":
    main()
