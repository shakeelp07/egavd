"""Family-based, class-stratified train/val/test splits (M1). Rules in docs/DECISIONS.md."""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from egavd.dataset.ingest import ApkRecord

SPLITS = ("train", "val", "test")
FRACTIONS = {"train": 0.6, "val": 0.2, "test": 0.2}
# Exact integer weights (fractions x 5): float sums differ between Python 3.11 and 3.12 (sum() became
# compensated in 3.12), which flipped near-ties; all split arithmetic is integer/Fraction (docs/DECISIONS.md).
WEIGHTS = {"train": 3, "val": 1, "test": 1}
SCALE = 5


def split_members(labels: Iterable[dict[str, Any]], index: Iterable[ApkRecord]) -> dict[str, set[str]]:
    """family -> APK sha256s in the splits: labelled APKs + secure twins of families that have one."""
    recs = list(index)
    by_sha = {r.sha256: r for r in recs}
    members: dict[str, set[str]] = defaultdict(set)
    for lab in labels:
        rec = by_sha.get(lab["apk_sha256"])
        if rec is None:
            raise ValueError(f"label {lab['label_id']}: APK not in the index")
        members[rec.family].add(rec.sha256)
    for r in recs:
        if r.variant == "secure" and r.family in members:
            members[r.family].add(r.sha256)
    return dict(members)


def _distance(counts: Mapping[str, Counter[str]], totals: Counter[str]) -> int:
    """5 x the L1 distance between per-split class counts and the 60/20/20 targets (exact integers)."""
    return sum(abs(SCALE * counts[s][c] - WEIGHTS[s] * totals[c]) for s in SPLITS for c in sorted(totals))


def assign_families(family_classes: Mapping[str, Counter[str]], seed: int) -> dict[str, str]:
    """family -> split. Largest families first; each goes where per-class counts stay closest to 60/20/20.

    ``family_classes`` counts vulnerable labels per class for each family (empty Counter for families with
    only secure twins). Deterministic and platform-independent: integer/Fraction arithmetic, ties ordered by
    sha256(seed + family).
    """
    from fractions import Fraction

    totals: Counter[str] = Counter()
    for c in family_classes.values():
        totals.update(c)
    order = sorted(family_classes, key=lambda f: (-sum(family_classes[f].values()),
                                                  hashlib.sha256(f"{seed}:{f}".encode()).hexdigest()))
    counts: dict[str, Counter[str]] = {s: Counter() for s in SPLITS}
    sizes: Counter[str] = Counter()
    out: dict[str, str] = {}
    n_fam = len(order)
    for fam in order:
        fc = family_classes[fam]

        def cost(s: str, fc: Counter[str] = fc) -> tuple[int, Fraction, int]:
            trial = {k: (v + fc if k == s else v) for k, v in counts.items()}
            # tie-break (and label-free families): fill splits in proportion to their target share
            return (_distance(trial, totals), Fraction((sizes[s] + 1) * SCALE, WEIGHTS[s] * n_fam),
                    SPLITS.index(s))

        best = min(SPLITS, key=cost)
        out[fam] = best
        counts[best] = counts[best] + fc
        sizes[best] += 1
    return out


def make_splits(
    labels: list[dict[str, Any]], index: list[ApkRecord], seed: int
) -> tuple[dict[str, list[str]], dict[str, str]]:
    """(split -> sorted APK sha256s, family -> split)."""
    members = split_members(labels, index)
    fam_of = {r.sha256: r.family for r in index}
    family_classes: dict[str, Counter[str]] = {f: Counter() for f in members}
    for lab in labels:
        if lab["is_vulnerable"]:
            family_classes[fam_of[lab["apk_sha256"]]][lab["class_id"]] += 1
    assignment = assign_families(family_classes, seed)
    splits: dict[str, list[str]] = {s: [] for s in SPLITS}
    for fam, shas in members.items():
        splits[assignment[fam]].extend(shas)
    return {s: sorted(v) for s, v in splits.items()}, assignment


def read_splits(split_dir: Path) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for s in SPLITS:
        f = split_dir / f"{s}.txt"
        if f.is_file():
            out[s] = [x.strip() for x in f.read_text(encoding="utf-8").splitlines() if x.strip()]
    return out


def family_leaks(splits: Mapping[str, list[str]], index: Iterable[ApkRecord]) -> list[str]:
    """Families whose APKs appear in more than one split (must be empty)."""
    fam_of = {r.sha256: r.family for r in index}
    where: dict[str, set[str]] = defaultdict(set)
    for s, shas in splits.items():
        for sha in shas:
            where[fam_of.get(sha, sha)].add(s)
    return sorted(f for f, ss in where.items() if len(ss) > 1)


def write_splits(split_dir: Path, splits: Mapping[str, list[str]], *, allow_refreeze: bool = False) -> str:
    """Write the split files; returns sha256 of test.txt. Refuses to replace an existing test split."""
    split_dir.mkdir(parents=True, exist_ok=True)
    test = split_dir / "test.txt"
    if test.exists() and not allow_refreeze:
        raise FileExistsError(f"{test} exists and is frozen (golden rule 5); not overwriting")
    for s in SPLITS:
        text = "".join(x + "\n" for x in splits[s])
        (split_dir / f"{s}.txt").write_text(text, encoding="utf-8", newline="\n")
    return hashlib.sha256(test.read_bytes()).hexdigest()


DRAFT_FILES = (
    "data/labels.draft.jsonl",
    "data/labels.draft.droidbench.jsonl",
    "data/labels.draft.iccbench.jsonl",
    "data/labels.draft.insecurebank.jsonl",
    "data/labels.jsonl",
)


def provisional_splits(root: Path | None = None) -> dict[str, list[str]]:
    """Same assignment make_splits.py would freeze (draft + confirmed labels, run.seed), computed in memory.

    Used only until data/splits/ is frozen; never written to disk (docs/DECISIONS.md).
    """
    from egavd import store
    from egavd.config import load_config
    from egavd.dataset.ingest import read_index
    from egavd.store import REPO_ROOT

    base = root or REPO_ROOT
    by_id: dict[str, dict[str, Any]] = {}
    for name in DRAFT_FILES:
        f = base / name
        if f.is_file():
            by_id.update({lab["label_id"]: lab for lab in store.read_jsonl(f, "label")})
    seed = load_config(base / "configs" / "default.yaml").run.seed
    splits, _ = make_splits(list(by_id.values()), read_index(base / "data" / "apk_index.csv"), seed)
    return splits
