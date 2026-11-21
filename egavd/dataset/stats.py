"""Dataset statistics and the M1 acceptance check."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from egavd.dataset.ingest import ApkRecord
from egavd.dataset.splits import family_leaks

MIN_VULNERABLE = 150


@dataclass
class Stats:
    tables: dict[str, dict[str, Counter[str]]] = field(default_factory=dict)
    totals: dict[str, int] = field(default_factory=dict)
    failures: list[str] = field(default_factory=list)


def compute(labels: list[dict[str, Any]], index: Iterable[ApkRecord], splits: Mapping[str, list[str]],
            validation_errors: int = 0) -> Stats:
    recs = list(index)
    by_sha = {r.sha256: r for r in recs}
    split_of = {sha: s for s, shas in splits.items() for sha in shas}
    st = Stats()

    def table(name: str, key: Any) -> None:
        t: dict[str, Counter[str]] = {}
        for lab in labels:
            row = t.setdefault(str(key(lab)), Counter())
            row["vulnerable" if lab["is_vulnerable"] else "secure"] += 1
            if lab["is_vulnerable"] and lab.get("confirmed"):
                row["confirmed vulnerable"] += 1
        st.tables[name] = dict(sorted(t.items()))

    table("class", lambda lab: lab["class_id"])
    table("source", lambda lab: lab["source"])
    table("split", lambda lab: split_of.get(lab["apk_sha256"], "(none)"))
    table("tier (vulnerable only)", lambda lab: (lab.get("reachability_tier") or "(unset)")
          if lab["is_vulnerable"] else "n/a (secure)")
    table("review", lambda lab: lab.get("review_method")
          or ("unconfirmed" if not lab.get("confirmed") else "?"))

    vuln = [lab for lab in labels if lab["is_vulnerable"]]
    confirmed_vuln = [lab for lab in vuln if lab.get("confirmed")]
    secure_apks = sorted({sha for sha in split_of if by_sha.get(sha) and by_sha[sha].variant == "secure"})
    st.totals = {
        "labels": len(labels), "vulnerable": len(vuln), "confirmed vulnerable": len(confirmed_vuln),
        "secure-twin labels": len(labels) - len(vuln), "secure-twin APKs in splits": len(secure_apks),
        "APKs in splits": len(split_of), "families": len({by_sha[s].family for s in split_of if s in by_sha}),
    }
    if validation_errors:
        st.failures.append(f"{validation_errors} label validation errors (validate_labels --strict)")
    if len(confirmed_vuln) < MIN_VULNERABLE:
        st.failures.append(f"only {len(confirmed_vuln)} confirmed vulnerable labels (need {MIN_VULNERABLE})")
    if not secure_apks:
        st.failures.append("no secure-twin APKs in the splits")
    if not splits:
        st.failures.append("no splits in data/splits/")
    else:
        missing = sorted({lab["apk_sha256"] for lab in labels} - set(split_of))
        if missing:
            st.failures.append(f"{len(missing)} labelled APKs are in no split")
        leaks = family_leaks(splits, recs)
        if leaks:
            st.failures.append(f"families in more than one split: {', '.join(leaks[:5])}")
    return st


def render(st: Stats) -> str:
    lines: list[str] = []
    for name, t in st.tables.items():
        cols = ["vulnerable", "confirmed vulnerable", "secure"]
        w = max([len(k) for k in t] + [len(name)])
        lines.append(f"\n{name:<{w}}  " + "  ".join(f"{c:>20}" for c in cols))
        for k, row in t.items():
            lines.append(f"{k:<{w}}  " + "  ".join(f"{row[c]:>20}" for c in cols))
    lines.append("")
    lines += [f"{k}: {v}" for k, v in st.totals.items()]
    lines.append("")
    lines += [f"FAIL: {f}" for f in st.failures] or ["M1 acceptance checks: all pass"]
    return "\n".join(lines)
