import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
spec = importlib.util.spec_from_file_location("human_review", ROOT / "scripts" / "human_review.py")
assert spec and spec.loader
hr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hr)

KEY = {
    "R001": {"labels": ["L1"], "systems": ["ALL", "B3", "OURS_7B"]},
    "R002": {"labels": [], "systems": ["ALL", "OURS_7B"]},
    "R003": {"labels": [], "systems": ["ALL", "B3", "OURS_7B"]},
    "R004": {"labels": [], "systems": ["ALL"]},
}


def test_only_items_both_reviewers_call_real_are_added():
    a = {"R001": "yes", "R002": "yes", "R003": "yes", "R004": "no"}
    b = {"R001": "yes", "R002": "yes", "R003": "no", "R004": "no"}
    r = hr.score(KEY, a, b)
    assert r["unlabelled_but_both_say_yes"] == ["R002"]
    assert r["original_labels"]["OURS_7B"] == {"tp": 1, "fp": 2, "fn": 0, "precision": 0.3333, "recall": 1.0,
                                               "f1": 0.5}
    assert r["labels_plus_human_additions"]["OURS_7B"]["fp"] == 1
    assert r["labels_plus_human_additions"]["B3"]["fn"] == 1  # an added flaw counts against systems that miss it
    assert r["undecided"] == 1


def test_kappa():
    assert hr.kappa(["yes", "no"], ["yes", "no"]) == 1
    assert hr.kappa(["yes", "yes", "no", "no"], ["yes", "no", "yes", "no"]) == pytest.approx(0)


def test_sheet_is_blind_and_escaped():
    cand = {"candidate_id": "C-secret-1", "class_id": "log_leak", "producer": "semgrep",
            "rule_id": "egavd-rule"}
    sl = {"deterministic_tier": "T2", "evidence": [
        {"id": "E1", "type": "code", "method": "<edu.ksu.cs.secure.B: void m()>",
         "text": "Log.d(a < b)</pre><script>x()</script>"},
        {"id": "E2", "type": "standard", "text": "CWE-532"}]}
    page = hr.render([("R001", cand, sl)])
    for leak in ("C-secret-1", "semgrep", "egavd-rule", "T2", "CWE-532", "<script>x()", "cs.secure"):
        assert leak not in page
    assert "&lt;edu.ksu.cs.app.B: void m()&gt;" in page


def test_a_label_matched_by_two_items_counts_once():
    items = {"L1": {"R001", "R002"}}
    assert hr.prf({"R001", "R002"}, items, set())["tp"] == 1
    assert hr.prf({"R002"}, items, set()) == {"tp": 1, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0}
