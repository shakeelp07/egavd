from __future__ import annotations

from pathlib import Path

import pytest

from egavd.dataset.apply_review import apply_review, read_decisions


def _draft(n: int) -> dict:
    return {"label_id": f"L-aaaaaaaa-{n}", "apk_sha256": "a" * 64, "source": "ghera", "family": "f",
            "is_vulnerable": True, "class_id": "sqli", "notes": "prefill", "labelled_by": "prefill",
            "confirmed": False}


def test_apply(tmp_path: Path) -> None:
    p = tmp_path / "d.csv"
    p.write_text("﻿label_id,decision,comment\nL-aaaaaaaa-1,y,looks right\nL-aaaaaaaa-2,N,\n"
                 "L-aaaaaaaa-3,fix,wrong method\nL-zzzzzzzz-1,y,\n", encoding="utf-8")
    old = dict(_draft(2), confirmed=True, labelled_by="XY")
    other = dict(_draft(9), confirmed=True, labelled_by="XY")
    res = apply_review([_draft(n) for n in (1, 2, 3, 4)], read_decisions(p), "AB", [old, other])
    assert res.confirmed == ["L-aaaaaaaa-1"] and res.dropped == ["L-aaaaaaaa-2"]
    assert res.to_fix == [("L-aaaaaaaa-3", "wrong method")] and res.undecided == ["L-aaaaaaaa-4"]
    assert res.unknown == ["L-zzzzzzzz-1"]
    ids = {lab["label_id"]: lab for lab in res.labels}
    assert set(ids) == {"L-aaaaaaaa-1", "L-aaaaaaaa-9"}  # re-reviewed "n" removes the old copy of -2
    assert ids["L-aaaaaaaa-1"]["confirmed"] is True and ids["L-aaaaaaaa-1"]["labelled_by"] == "AB"
    assert ids["L-aaaaaaaa-1"]["notes"].endswith("review: looks right")


def test_rejects_bad_input(tmp_path: Path) -> None:
    p = tmp_path / "d.csv"
    p.write_text("label_id,decision,comment\nL-aaaaaaaa-1,maybe,\n", encoding="utf-8")
    with pytest.raises(ValueError, match="y, n or fix"):
        read_decisions(p)
    for who in ("", "prefill", "GPT", "ai:gpt-pro"):
        with pytest.raises(ValueError, match="human"):
            apply_review([_draft(1)], {}, who)


def test_ai_review_method() -> None:
    res = apply_review([_draft(1)], {"L-aaaaaaaa-1": ("y", "")}, "gpt-pro", method="ai")
    lab = res.labels[0]
    assert (lab["labelled_by"], lab["review_method"], lab["confirmed"]) == ("ai:gpt-pro", "ai", True)
    spot = apply_review([lab], {"L-aaaaaaaa-1": ("y", "")}, "AB", method="ai_spotchecked").labels[0]
    assert (spot["labelled_by"], spot["review_method"]) == ("AB", "ai_spotchecked")


def test_remap_decisions_by_content() -> None:
    from egavd.dataset.apply_review import remap_decisions

    m, n, o = "<a.B: void m()>", "<a.B: void n()>", "<a.B: void o()>"
    old = [dict(_draft(1), method_signature=m), dict(_draft(2), method_signature=n)]
    new = [dict(_draft(5), method_signature=m), dict(_draft(6), method_signature=o)]
    got, fresh = remap_decisions(old, {"L-aaaaaaaa-1": ("y", "ok"), "L-aaaaaaaa-2": ("n", "")}, new)
    assert got == {"L-aaaaaaaa-5": ("y", "ok")} and fresh == ["L-aaaaaaaa-6"]


def test_spotcheck_sample_is_deterministic_and_sized() -> None:
    from egavd.dataset.apply_review import spotcheck_sample

    labs = [dict(_draft(n), review_method="ai") for n in range(1, 41)]
    labs.append(dict(_draft(99), review_method="human"))
    s = spotcheck_sample(labs)
    assert len(s) == 10 and s == spotcheck_sample(list(reversed(labs))) and "L-aaaaaaaa-99" not in s


def test_apply_tiers(tmp_path: Path) -> None:
    from egavd.dataset.apply_review import apply_tiers, read_tier_decisions

    p = tmp_path / "t.csv"
    p.write_text("label_id,decision,comment\nL-aaaaaaaa-1,t2,exported\nL-aaaaaaaa-2,,\n", encoding="utf-8")
    dec = read_tier_decisions(p)
    assert dec == {"L-aaaaaaaa-1": ("T2", "exported")}
    labs, n = apply_tiers([_draft(1), _draft(2), dict(_draft(3), is_vulnerable=False)], dec, "ai:gpt-pro")
    assert n == 1 and labs[0]["reachability_tier"] == "T2" and "reviewed by ai:gpt-pro" in labs[0]["notes"]
    p.write_text("label_id,decision\nL-aaaaaaaa-1,T9\n", encoding="utf-8")
    with pytest.raises(ValueError, match="T1, T2"):
        read_tier_decisions(p)
