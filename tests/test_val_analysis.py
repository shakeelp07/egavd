import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("val_analysis", ROOT / "scripts" / "val_analysis.py")
assert spec and spec.loader
va = importlib.util.module_from_spec(spec)
spec.loader.exec_module(va)

SHA = "a" * 64


def cand(n, method="<a.B: void m()>", cls="log_leak"):
    return {"candidate_id": f"C-{n}", "apk_sha256": SHA, "class_id": cls, "producer": "semgrep",
            "sink": {"method": method, "api": None}, "sink_method": method, "sink_api": None,
            "component": None, "confidence": 1.0}


@pytest.fixture(autouse=True)
def plain_candidates(monkeypatch):
    from egavd.eval.match import Pred

    monkeypatch.setattr(va, "from_candidate", lambda c: Pred(
        c["candidate_id"], c["apk_sha256"], c["class_id"], c["sink_method"], c["component"], None, 1.0))


def test_merge_keeps_one_report_per_weakness():
    cs = [cand(1), cand(2), cand(3, "<a.B: void n()>"), cand(4, cls="sqli")]
    assert [c["candidate_id"] for c in va.merge(cs)] == ["C-1", "C-3", "C-4"]


def test_confusion_adds_up_to_the_pool():
    label = {"label_id": "L1", "apk_sha256": SHA, "class_id": "log_leak", "is_vulnerable": True,
             "method_signature": "<a.B: void m()>", "component": None, "sink_api": None}
    pool = [cand(1), cand(2, "<a.B: void n()>"), cand(3, "<a.B: void o()>")]
    c = va.confusion(pool[:2], pool, [label])
    assert (c["tp"], c["fp"], c["fn"], c["tn"]) == (1, 1, 0, 1)


def test_named_identifiers_reads_only_backticks():
    assert va.named_identifiers("calls `handler.proceed()` in MyClient") == {"handler", "proceed"}


def test_evidence_report_escapes_app_text(monkeypatch):
    finding = {"candidate_id": "C-1", "verdict": "vulnerable", "cwe": "CWE-532", "evidence_ids": ["E1"],
               "reachability": {"tier": "T2"}, "reasoning": "<script>x</script>"}
    rec = {"class_id": "log_leak", "finding": finding, "verification": {"verified": True, "hard_failed": []}}
    ev = {"id": "E1", "type": "code", "method": "<a.B: void m()>", "text": "if (a < b) {}"}
    monkeypatch.setattr(va.runner, "_apk_data", lambda run, sha: {
        "verified": [rec], "rejected": [], "slices": {"C-1": {"evidence": [ev]}}})
    page = va.evidence_report(Path("."), "demo", [SHA], {SHA: "my & app.apk"})
    assert "<script>" not in page
    assert "&lt;a.B: void m()&gt;" in page and "if (a &lt; b)" in page and "my &amp; app.apk" in page
