from __future__ import annotations

from collections import Counter
from pathlib import Path

import pytest

from egavd.dataset.ingest import ApkRecord
from egavd.dataset.splits import SPLITS, assign_families, family_leaks, make_splits, read_splits, write_splits
from egavd.dataset.stats import compute, render


def _rec(n: int, fam: str, variant: str = "benign") -> ApkRecord:
    return ApkRecord(sha256=f"{n:064x}", source="ghera", app_name=f"a{n}", family=fam, has_source=True,
                     variant=variant, raw_path=f"r/{n}.apk")  # type: ignore[arg-type]


def _lab(n: int, rec: ApkRecord, cls: str, vuln: bool = True, confirmed: bool = True) -> dict:
    return {"label_id": f"L-{rec.sha256[:8]}-{n}", "apk_sha256": rec.sha256, "source": "ghera",
            "family": rec.family,
            "is_vulnerable": vuln, "class_id": cls, "confirmed": confirmed,
            "review_method": "ai" if confirmed else None, "reachability_tier": "T2" if vuln else None}


def _dataset() -> tuple[list[dict], list[ApkRecord]]:
    recs, labs = [], []
    for i in range(20):  # 20 families: benign + secure + malicious
        fam = f"f{i}"
        b, s, m = _rec(3 * i + 1, fam), _rec(3 * i + 2, fam, "secure"), _rec(3 * i + 3, fam, "malicious")
        recs += [b, s, m]
        labs.append(_lab(1, b, "sqli" if i < 5 else "log_leak"))
    recs.append(_rec(999, "unlabelled"))
    return labs, recs


def test_splits_are_family_disjoint_stratified_and_deterministic() -> None:
    labs, recs = _dataset()
    splits, assignment = make_splits(labs, recs, seed=13)
    assert family_leaks(splits, recs) == []
    assert splits == make_splits(list(reversed(labs)), list(reversed(recs)), seed=13)[0]
    all_shas = {s for v in splits.values() for s in v}
    by_sha = {r.sha256: r for r in recs}
    assert all(by_sha[s].variant != "malicious" for s in all_shas)  # attacker apps excluded
    assert f"{999:064x}" not in all_shas  # unlabelled APK excluded
    assert sum(1 for s in all_shas if by_sha[s].variant == "secure") == 20  # every twin included
    per = {s: Counter(lab["class_id"] for lab in labs if lab["apk_sha256"] in splits[s]) for s in SPLITS}
    assert per["train"]["sqli"] == 3 and per["val"]["sqli"] == 1 and per["test"]["sqli"] == 1
    assert per["train"]["log_leak"] == 9 and per["val"]["log_leak"] == 3 and per["test"]["log_leak"] == 3


def test_assign_handles_label_free_families() -> None:
    fams = {f"x{i}": Counter() for i in range(10)}
    got = Counter(assign_families(fams, seed=1).values())
    assert got == {"train": 6, "val": 2, "test": 2}


def test_write_refuses_to_replace_test(tmp_path: Path) -> None:
    labs, recs = _dataset()
    splits, _ = make_splits(labs, recs, seed=13)
    digest = write_splits(tmp_path, splits)
    assert len(digest) == 64 and read_splits(tmp_path) == splits
    with pytest.raises(FileExistsError, match="frozen"):
        write_splits(tmp_path, splits)


def test_stats_acceptance() -> None:
    labs, recs = _dataset()
    splits, _ = make_splits(labs, recs, seed=13)
    st = compute(labs, recs, splits)
    assert st.totals["confirmed vulnerable"] == 20 and st.totals["secure-twin APKs in splits"] == 20
    assert st.failures == ["only 20 confirmed vulnerable labels (need 150)"]
    assert "sqli" in render(st)
    bad = dict(splits, val=splits["val"] + splits["train"][:1])
    assert any("more than one split" in f for f in compute(labs, recs, bad).failures)
    assert any("no splits" in f for f in compute(labs, recs, {}).failures)
