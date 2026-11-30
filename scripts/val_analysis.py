"""Validation analysis from run files: confusion matrices, merged reports, verifier coverage, evidence report.

Reads validation only, never the test split. "Merged" counts reports with the same APK, class, method and
component as one; the rule is applied to every system alike (docs/DECISIONS.md, 2026-11-30).

    python scripts/val_analysis.py --run 7B=D:/egavd-data/runs/m2 --run 14B=D:/egavd-data/runs/m2_qwen14b \
        --out report/val_analysis
"""

from __future__ import annotations

import argparse
import html
import json
import logging
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from egavd.cli import split_apks
from egavd.eval import runner
from egavd.eval.match import from_candidate, load_eval_labels
from egavd.eval.metrics import detection, faithfulness
from egavd.store import REPO_ROOT, RunPaths
from egavd.verify.citation_verifier import SIG_RE

log = logging.getLogger("val_analysis")
TICKED = re.compile(r"`([^`]+)`")
IDENT = re.compile(r"[A-Za-z_$][\w$]{2,}")


def merge(cands: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """First candidate (by id) of each (APK, class, method, component)."""
    out: dict[tuple[Any, ...], dict[str, Any]] = {}
    for c in sorted(cands, key=lambda c: str(c["candidate_id"])):
        p = from_candidate(c)
        out.setdefault((p.apk_sha256, p.class_id, p.method, p.component), c)
    return list(out.values())


def confusion(reported: Sequence[dict[str, Any]], pool: Sequence[dict[str, Any]],
              labels: list[dict[str, Any]]) -> dict[str, Any]:
    """TP/FP/FN from label matching; TN = pool items that match no label and were not reported."""
    det = detection([from_candidate(c) for c in reported], labels)
    m = det["micro"]
    pool_tp = detection([from_candidate(c) for c in pool], labels)["micro"]["tp"]
    tn = len(pool) - pool_tp - m["fp"]
    if tn < 0:
        raise ValueError("reported items are not a subset of the pool")
    return {"tp": m["tp"], "fp": m["fp"], "fn": m["fn"], "tn": tn, "precision": m["precision"],
            "recall": m["recall"], "f1": m["f1"], "macro_f1": det["macro"]["f1"],
            "fpr_secure_twins": det["fpr_secure_twins"]}


def named_identifiers(reasoning: str) -> set[str]:
    """Identifiers the explanation puts in backticks, e.g. `handler.proceed()` -> handler, proceed."""
    return {i for t in TICKED.findall(reasoning) for i in IDENT.findall(t)}


def app_words(root: Path) -> set[str]:
    words: set[str] = set()
    files = [*(root / "artifacts" / "sources").rglob("*.java"), root / "artifacts" / "manifest.xml",
             root / "artifacts" / "methods.jsonl"]
    for f in files:
        if f.is_file():
            words |= set(IDENT.findall(f.read_text(encoding="utf-8", errors="replace")))
    return words


def analyse(root: Path, labels_all: list[dict[str, Any]]) -> dict[str, Any]:
    run = RunPaths(root)
    shas = [s for s, _ in split_apks("val")]
    labels = [x for x in labels_all if x["apk_sha256"] in set(shas)]
    data = {s: runner._apk_data(run, s) for s in shas}
    recs = [(s, r) for s, d in data.items() for r in d["verified"] + d["rejected"]]
    rep = {r["finding"]["candidate_id"] for d in data.values() for r in d["verified"]
           if r["finding"]["verdict"] == "vulnerable"}
    pool = [c for d in data.values() for c in d["cands"]]
    systems = {
        "ALL": pool,
        "B2": [c for c in pool if c["producer"] in ("flowdroid", "manifest_rules")],
        "B3": [c for c in pool if c["producer"] == "semgrep"],
        "OURS": [c for c in pool if c["candidate_id"] in rep],
    }
    raw = {k: confusion(v, pool, labels) for k, v in systems.items()}
    merged_pool = merge(pool)
    merged = {k: confusion(merge(v), merged_pool, labels) for k, v in systems.items()}

    with_names = not_in_slice = not_in_app = 0
    examples: list[dict[str, Any]] = []
    for sha, d in data.items():
        words: set[str] | None = None
        for r in d["verified"] + d["rejected"]:
            f = r["finding"]
            names = named_identifiers(f.get("reasoning") or "")
            if not names:
                continue
            with_names += 1
            seen = set(IDENT.findall(json.dumps(d["slices"][f["candidate_id"]], ensure_ascii=False)))
            missing = names - seen
            if missing:
                not_in_slice += 1
                words = app_words(root / sha) if words is None else words
                gone = sorted(missing - words)
                not_in_app += bool(gone)
                examples.append({"candidate_id": f["candidate_id"], "not_in_slice": sorted(missing),
                                 "not_in_app": gone})
    return {
        "raw": raw, "merged": merged,
        "faithfulness": faithfulness([r for _, r in recs], {k: v for d in data.values()
                                                             for k, v in d["slices"].items()}),
        "verifier_coverage": {
            "findings": len(recs),
            "with_code_quotes": sum(bool(r["finding"].get("quotes")) for _, r in recs),
            "with_method_signature_in_text": sum(bool(SIG_RE.search(r["finding"].get("reasoning") or ""))
                                                 for _, r in recs),
            "citing_taint_steps": sum(bool(r["finding"].get("taint_path")) for _, r in recs),
        },
        "explanation_text": {"naming_identifiers": with_names, "with_one_not_in_its_evidence": not_in_slice,
                             "with_one_nowhere_in_the_app": not_in_app, "examples": examples},
    }


def figure(results: dict[str, Any], out: Path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(len(results), 2, figsize=(9.5, 3.8 * len(results)), squeeze=False)
    for row, (name, r) in zip(axes, results.items(), strict=True):
        for ax, kind in zip(row, ("raw", "merged"), strict=True):
            c = r[kind]["OURS"]
            grid = [[c["tp"], c["fn"]], [c["fp"], c["tn"]]]
            top = max(map(max, grid))
            ax.imshow(grid, cmap="Blues", vmin=0, vmax=top)
            for i, (line, tags) in enumerate(zip(grid, (("TP", "FN"), ("FP", "TN")), strict=True)):
                for j, v in enumerate(line):
                    ax.text(j, i, f"{tags[j]}\n{v}", ha="center", va="center", fontsize=13,
                            color="white" if v > top * 0.55 else "black")
            ax.set_xticks([0, 1], ["reported", "not reported"])
            ax.set_yticks([0, 1], ["labelled flaw", "no label"])
            ax.set_title(f"{name}, {kind}: P {c['precision']:.2f}  R {c['recall']:.2f}  F1 {c['f1']:.2f}",
                         fontsize=10)
    fig.tight_layout()
    fig.savefig(out, metadata={"CreationDate": None})
    plt.close(fig)


def evidence_report(root: Path, title: str, shas: Sequence[str],
                    names: dict[str, str] | None = None) -> str:
    """Printable HTML: every finding of ``shas`` with the evidence it cites and the verifier's result."""
    run, e = RunPaths(root), html.escape
    parts = [f"<!doctype html><meta charset='utf-8'><title>EGAVD evidence report</title><style>"
             "body{font:15px/1.5 sans-serif;max-width:900px;margin:2em auto;padding:0 1em}"
             "pre{background:#f3f3f0;padding:8px;white-space:pre-wrap;overflow-wrap:anywhere}"
             "article{border-top:2px solid #ccc;break-inside:avoid-page}</style>"
             f"<h1>EGAVD evidence report: {e(title)}</h1>"
             "<p>Each finding with the evidence it cites. "
             "The verifier checks citations. It "
             "does not check that the explanation or the verdict is "
             "right.</p>"]
    for sha in shas:
        d = runner._apk_data(run, sha)
        apk = e((names or {}).get(sha, f"APK {sha[:16]}"))
        for r in d["verified"] + d["rejected"]:
            f, v = r["finding"], r["verification"]
            status = "citations verified" if v["verified"] else "REJECTED " + ", ".join(v["hard_failed"])
            ev = {x["id"]: x for x in d["slices"][f["candidate_id"]]["evidence"]}
            parts.append(f"<article><h2>{e(f['candidate_id'])}: {e(r['class_id'])}</h2><p>{apk} | "
                         f"<b>{e(f['verdict'])}</b> | {e(f['cwe'])} | tier {e(f['reachability']['tier'])} | "
                         f"{status}</p><p>Model's explanation: {e(f.get('reasoning') or '')}</p>")
            for i in dict.fromkeys([*f.get("evidence_ids", []), *(f.get("taint_path") or [])]):
                x = ev.get(i, {})
                where = x.get("method") or x.get("xml_path") or x.get("standard_ref") or ""
                parts.append(f"<p>{e(i)} ({e(x.get('type', 'unknown'))}) {e(where)}</p>"
                             f"<pre>{e(x.get('text', ''))}</pre>")
            parts.append("</article>")
    return "\n".join(parts)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run", action="append", required=True, help="NAME=run directory (repeatable)")
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    labels, _ = load_eval_labels(REPO_ROOT)
    runs = {n: Path(p) for n, p in (x.split("=", 1) for x in a.run)}
    results = {n: analyse(p, labels) for n, p in runs.items()}
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "val_analysis.json").write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", "utf-8")
    figure(results, a.out / "confusion_val.pdf")
    for n, p in runs.items():
        page = evidence_report(p, f"validation, {n} judge", [s for s, _ in split_apks("val")])
        (a.out / f"evidence_report_{n}.html").write_text(page, encoding="utf-8")
    log.info("wrote %s", a.out)


if __name__ == "__main__":
    main()
