from __future__ import annotations

from egavd.eval.match import Pred, label_matches, match

SHA = "a" * 64


def _lab(n: int, cls: str, method: str | None = None, comp: str | None = None, vuln: bool = True) -> dict:
    return {"label_id": f"L-aaaaaaaa-{n}", "apk_sha256": SHA, "class_id": cls, "method_signature": method,
            "component": comp, "is_vulnerable": vuln, "sink_api": None}


def test_method_match_and_class_mismatch() -> None:
    lab = _lab(1, "sqli", "<a.B: void f()>")
    assert label_matches(Pred("C-1", SHA, "sqli", "<a.B: void f()>"), lab)
    assert not label_matches(Pred("C-1", SHA, "log_leak", "<a.B: void f()>"), lab)
    assert not label_matches(Pred("C-1", "b" * 64, "sqli", "<a.B: void f()>"), lab)


def test_component_classes() -> None:
    comp_only = _lab(1, "exported_component", comp="a.R")
    assert label_matches(Pred("C-1", SHA, "exported_component", None, "a.R"), comp_only)
    assert label_matches(Pred("C-1", SHA, "exported_component", "<a.R: void x()>", "a.R"), comp_only)
    assert not label_matches(Pred("C-1", SHA, "exported_component", None, "a.S"), comp_only)
    both = _lab(2, "exported_component", "<a.M: void onCreate(android.os.Bundle)>", "a.R")
    assert label_matches(Pred("C-2", SHA, "exported_component", None, "a.R"), both)
    assert not label_matches(Pred("C-2", SHA, "exported_component", "<a.M: void other()>", "a.R"), both)


def test_greedy_one_to_one_and_secure_twins() -> None:
    labs = [_lab(1, "sqli", "<a.B: void f()>"), _lab(2, "sqli", "<a.B: void f()>", vuln=False)]
    preds = [Pred("C-1", SHA, "sqli", "<a.B: void f()>", confidence=0.9),
             Pred("C-2", SHA, "sqli", "<a.B: void f()>", confidence=0.5)]
    res = match(preds, labs)
    assert res.tp == [("C-1", "L-aaaaaaaa-1")] and res.fp == ["C-2"] and res.fn == []


def test_cost_counts_llm_tokens_once_per_real_call() -> None:
    from egavd.eval.runner import cost

    data = {
        "a": {"status": None, "llm": {"calls": 2, "prompt_tokens": 300, "completion_tokens": 50, "seconds": 10.0}},
        "b": {"status": None, "llm": {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "seconds": 0.0}},
    }
    c = cost(data, ["a", "b"])
    assert c["llm_calls"] == 2 and c["llm_tokens_total"] == 350 and c["llm_mean_seconds_per_call"] == 5.0
