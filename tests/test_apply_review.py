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


def _ai_label(lid: str, notes: str = "") -> dict:
    return {"apk_sha256": "a" * 64, "class_id": "data_leak", "component": None, "confirmed": True,
            "cwe": ["CWE-359"], "family": "droidbench/X", "is_vulnerable": True, "label_id": lid,
            "labelled_by": "ai:claude-opus-5.5", "manifest_xml_path": None,
            "method_signature": "<a.B: void f()>", "notes": notes, "reachability_tier": None,
            "review_method": "ai", "sink_api": None, "source": "droidbench"}


def test_apply_spotcheck_marks_agreed_and_reports_rate() -> None:
    import pytest

    from egavd.dataset.apply_review import apply_spotcheck

    labs = [_ai_label("L-1"), _ai_label("L-2"), _ai_label("L-3"), _ai_label("L-4")]
    dec = {"L-1": ("y", ""), "L-2": ("n", "not the root cause"), "L-3": ("", "")}
    out, s = apply_spotcheck(labs, dec, ["L-1", "L-2", "L-3"], "PK")
    by = {x["label_id"]: x for x in out}
    assert by["L-1"]["review_method"] == "ai_spotchecked" and by["L-1"]["labelled_by"] == "PK"
    assert "AI review by ai:claude-opus-5.5" in by["L-1"]["notes"]
    assert by["L-2"]["review_method"] == "ai" and by["L-4"]["review_method"] == "ai"
    assert s["agreed"] == 1 and s["decided"] == 2 and s["agreement_rate"] == 0.5
    assert s["undecided"] == ["L-3"] and s["disagreements"][0]["label_id"] == "L-2"
    from egavd import store

    store.validate(dict(by["L-1"], label_id="L-aaaaaaaa-1"), "label")  # agreed label still matches the schema
    with pytest.raises(ValueError):
        apply_spotcheck(labs, dec, ["L-1"], "ai:gpt")


def test_spotcheck_page_shows_source_line(tmp_path) -> None:
    from egavd.dataset.review import render_spotcheck_html, source_ref

    src = tmp_path / "DroidBench" / "A.java"
    src.parent.mkdir(parents=True)
    src.write_text("class A {\n  void f() { sms.sendTextMessage(x); }\n}\n", encoding="utf-8")
    notes = "prefill X/Y: DroidBench/A.java:2: sms.sendTextMessage(x); | review: ok"
    assert source_ref(notes) == ("DroidBench/A.java", 2)
    page = render_spotcheck_html([_ai_label("L-1", notes), _ai_label("L-9")], tmp_path, {"L-1"})
    assert "data-label='L-1'" in page and "L-9" not in page
    assert "class=\"hit\"" in page and "sendTextMessage" in page and "spotcheck_decisions.csv" in page
