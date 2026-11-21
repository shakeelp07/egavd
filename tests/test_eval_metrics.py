from __future__ import annotations

from egavd.eval.match import Pred
from egavd.eval.metrics import detection, faithfulness, precision_at_k, prf, tier_metrics

SHA, SEC = "a" * 64, "b" * 64
M = "<a.B: void f()>"


def _lab(n: int, sha: str, cls: str, vuln: bool) -> dict:
    return {"label_id": f"L-{sha[:8]}-{n}", "apk_sha256": sha, "class_id": cls, "method_signature": M,
            "component": None, "is_vulnerable": vuln, "sink_api": None}


def test_prf() -> None:
    assert prf(2, 2, 0) == {"precision": 0.5, "recall": 1.0, "f1": 0.6667, "tp": 2, "fp": 2, "fn": 0}
    assert prf(0, 0, 0)["f1"] == 0.0


def test_detection_and_secure_twins() -> None:
    labels = [_lab(1, SHA, "sqli", True), _lab(2, SHA, "log_leak", True), _lab(1, SEC, "sqli", False)]
    preds = [Pred("C-1", SHA, "sqli", M, confidence=0.9), Pred("C-2", SEC, "sqli", M, confidence=0.8)]
    d = detection(preds, labels)
    assert d["per_class"]["sqli"]["tp"] == 1 and d["per_class"]["log_leak"]["fn"] == 1
    assert d["micro"] == {"precision": 0.5, "recall": 0.5, "f1": 0.5, "tp": 1, "fp": 1, "fn": 1}
    assert d["fpr_secure_twins"] == 1.0 and d["macro"]["recall"] == 0.5


def test_tiers_and_precision_at_k() -> None:
    t = tier_metrics([("T2", "T2"), ("T2", "T3"), ("T3", "T3")])
    assert t["accuracy"] == 0.6667 and t["confusion"]["T2"] == {"T2": 1, "T3": 1} and t["tp_demoted_to_t3"] == 0.3333
    preds = [Pred("C-1", SHA, "x", None, confidence=0.1), Pred("C-2", SHA, "x", None, confidence=0.9)]
    assert precision_at_k(preds, {"C-1": "T2", "C-2": "T3"}, {"C-1"}, ks=(1, 2)) == {"p@1": 1.0, "p@2": 0.5}


def test_faithfulness() -> None:
    sl = {"evidence": [{"id": "E1"}, {"id": "E2"}]}
    ok = {"finding": {"candidate_id": "C-1", "evidence_ids": ["E1"], "quotes": [{"evidence_id": "E1", "text": "x"}],
                      "taint_path": []}, "verification": {"hard_failed": []}}
    bad = {"finding": {"candidate_id": "C-2", "evidence_ids": ["E1", "E9"], "quotes": [], "taint_path": []},
           "verification": {"hard_failed": ["E_ID_UNKNOWN"]}}
    f = faithfulness([ok, bad], {"C-1": sl, "C-2": sl})
    assert f["hallucination_rate"] == 0.5 and f["citation_validity"] == round(2 / 3, 4)
    assert f["hard_failures"] == {"E_ID_UNKNOWN": 1}
