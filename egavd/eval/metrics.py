"""Metrics for systems and baselines over a split (M8; definitions in docs/DECISIONS.md)."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from typing import Any

from egavd.eval.match import Pred, label_matches, match

TIERS3 = ("T1", "T2", "T3")
TIER_SORT = {"T1": 0, "T2": 1, "UNKNOWN": 2, "T3": 3}


def prf(tp: int, fp: int, fn: int) -> dict[str, float]:
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return {"precision": round(p, 4), "recall": round(r, 4), "f1": round(f, 4), "tp": tp, "fp": fp, "fn": fn}


def detection(preds: Sequence[Pred], labels: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Per-class and macro P/R/F1, micro totals, and FPR on secure twins."""
    res = match(preds, labels)
    pred_cls = {p.pred_id: p.class_id for p in preds}
    lab_cls = {lab["label_id"]: lab["class_id"] for lab in labels}
    tp: Counter[str] = Counter(lab_cls[lid] for _, lid in res.tp)
    fp: Counter[str] = Counter(pred_cls[pid] for pid in res.fp)
    fn: Counter[str] = Counter(lab_cls[lid] for lid in res.fn)
    classes = sorted({lab["class_id"] for lab in labels if lab["is_vulnerable"]})
    per = {c: prf(tp[c], fp[c], fn[c]) for c in classes}
    macro = {
        k: round(sum(per[c][k] for c in classes) / len(classes), 4) if classes else 0.0
        for k in ("precision", "recall", "f1")
    }
    secure = [lab for lab in labels if not lab["is_vulnerable"]]
    hit_secure = sum(
        1 for lab in secure if any(label_matches(p, {**lab, "is_vulnerable": True}) for p in preds)
    )
    return {
        "per_class": per,
        "macro": macro,
        "micro": prf(sum(tp.values()), sum(fp.values()), sum(fn.values())),
        "fpr_secure_twins": round(hit_secure / len(secure), 4) if secure else None,
        "secure_twin_labels": len(secure),
        "matches": res.tp,
    }


def tier_metrics(pairs: Iterable[tuple[str, str]]) -> dict[str, Any]:
    """pairs = (reference tier, predicted tier) over matched labels."""
    pairs = list(pairs)
    conf: dict[str, Counter[str]] = defaultdict(Counter)
    for ref, pred in pairs:
        conf[ref][pred] += 1
    acc = sum(1 for r, p in pairs if r == p) / len(pairs) if pairs else 0.0
    f1s = []
    for t in TIERS3:
        tp_ = sum(1 for r, p in pairs if r == t and p == t)
        fp_ = sum(1 for r, p in pairs if r != t and p == t)
        fn_ = sum(1 for r, p in pairs if r == t and p != t)
        if tp_ + fn_:
            f1s.append(prf(tp_, fp_, fn_)["f1"])
    return {
        "n": len(pairs),
        "accuracy": round(acc, 4),
        "macro_f1": round(sum(f1s) / len(f1s), 4) if f1s else 0.0,
        "confusion": {r: dict(c) for r, c in sorted(conf.items())},
        "tp_demoted_to_t3": round(sum(1 for r, p in pairs if r != "T3" and p == "T3") / len(pairs), 4)
        if pairs
        else 0.0,
    }


def precision_at_k(
    preds: Sequence[Pred], tiers: dict[str, str], tp_ids: set[str], ks: Sequence[int] = (5, 10, 20)
) -> dict[str, float]:
    ranked = sorted(
        preds, key=lambda p: (TIER_SORT.get(tiers.get(p.pred_id, "UNKNOWN"), 2), -p.confidence, p.pred_id)
    )
    out = {}
    for k in ks:
        top = ranked[:k]
        out[f"p@{k}"] = round(sum(1 for p in top if p.pred_id in tp_ids) / len(top), 4) if top else 0.0
    return out


def faithfulness(records: Sequence[dict[str, Any]], slices: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """records = verified_finding records (verified + rejected, before filtering)."""
    total_ids = valid_ids = 0
    halluc = 0
    reasons: Counter[str] = Counter()
    for rec in records:
        f, v = rec["finding"], rec["verification"]
        if v["hard_failed"]:
            halluc += 1
            reasons.update(v["hard_failed"])
        sl = slices.get(f["candidate_id"])
        ev = {e["id"] for e in sl["evidence"]} if sl else set()
        quote_ok = "E_QUOTE_MISMATCH" not in v["hard_failed"]
        quoted = {q["evidence_id"] for q in f.get("quotes") or []}
        for i in set(f.get("evidence_ids", [])) | quoted | set(f.get("taint_path") or []):
            total_ids += 1
            valid_ids += i in ev and (quote_ok or i not in quoted)
    n = len(records)
    return {
        "findings": n,
        "citation_validity": round(valid_ids / total_ids, 4) if total_ids else None,
        "hallucination_rate": round(halluc / n, 4) if n else None,
        "hard_failures": dict(reasons),
    }


def root_cause_accuracy(
    matches: Sequence[tuple[str, str]],
    findings: dict[str, dict[str, Any]],
    slices: dict[str, dict[str, Any]],
    labels: dict[str, dict[str, Any]],
) -> float | None:
    if not matches:
        return None
    ok = 0
    for cid, lid in matches:
        lab = labels[lid]
        f, sl = findings.get(cid), slices.get(cid)
        if not f or not sl or not lab.get("method_signature"):
            continue
        ev = {e["id"]: e for e in sl["evidence"]}
        cited = [
            ev[i].get("method") for i in f.get("evidence_ids", []) if i in ev and ev[i]["type"] == "code"
        ]
        ok += lab["method_signature"] in cited
    return round(ok / len(matches), 4)
