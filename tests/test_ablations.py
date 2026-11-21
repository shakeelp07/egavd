from __future__ import annotations

from pathlib import Path

from egavd.eval.ablations import AblationPaths, mcnemar, subsample


def test_subsample_deterministic() -> None:
    ids = [f"C-aaaaaaaa-{i}" for i in range(100)]
    s = subsample(ids, 10)
    assert len(s) == 10 and s == subsample(list(reversed(ids)), 10)


def test_ablation_paths(tmp_path: Path) -> None:
    p = AblationPaths(tmp_path, "no_rag")
    assert p.slice("C-1") == tmp_path / "ablations" / "no_rag" / "slices" / "C-1.json"
    assert p.candidates == tmp_path / "candidates.jsonl"  # shared
    assert AblationPaths(tmp_path, "full").judgement("C-1") == tmp_path / "judgements" / "C-1.json"


def test_mcnemar() -> None:
    r = mcnemar({"a", "b", "c", "d", "e", "f"}, {"a"}, "abcdefg")
    assert r["full_only"] == 5 and r["ablation_only"] == 0 and r["p_value"] == 0.0625
    assert mcnemar(set(), set(), "ab")["p_value"] == 1.0
