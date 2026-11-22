"""Match predictions (candidates or findings) to ground-truth labels (docs/EVALUATION.md)."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from egavd import store

MANIFEST_ONLY = frozenset({"exported_component"})
LABEL_FILES = (
    "data/labels.draft.jsonl",
    "data/labels.draft.droidbench.jsonl",
    "data/labels.draft.iccbench.jsonl",
    "data/labels.draft.insecurebank.jsonl",
)


@dataclass(frozen=True)
class Pred:
    """What matching needs from a candidate or a finding."""

    pred_id: str
    apk_sha256: str
    class_id: str
    method: str | None
    component: str | None = None
    sink_api: str | None = None
    confidence: float = 0.0


def from_candidate(c: dict[str, Any]) -> Pred:
    raw = c.get("raw") or {}
    return Pred(
        c["candidate_id"],
        c["apk_sha256"],
        c["class_id"],
        c.get("sink_method"),
        c.get("component"),
        raw.get("sink_api") if isinstance(raw, dict) else None,
    )


def label_matches(p: Pred, lab: dict[str, Any]) -> bool:
    if p.apk_sha256 != lab["apk_sha256"] or p.class_id != lab["class_id"]:
        return False
    lm, lc = lab.get("method_signature"), lab.get("component")
    if p.class_id in MANIFEST_ONLY:
        if not lc or p.component != lc:
            return False
        return not (lm and p.method) or p.method == lm
    if lm and p.method == lm:
        return True
    return bool(lab.get("sink_api")) and p.sink_api == lab.get("sink_api")


@dataclass
class MatchResult:
    tp: list[tuple[str, str]] = field(default_factory=list)  # (pred_id, label_id)
    fp: list[str] = field(default_factory=list)
    fn: list[str] = field(default_factory=list)


def match(preds: Sequence[Pred], labels: Sequence[dict[str, Any]]) -> MatchResult:
    """Greedy one-to-one matching by descending confidence. Secure-twin labels never match (they are FPs)."""
    vuln = [lab for lab in labels if lab["is_vulnerable"]]
    used: set[str] = set()
    res = MatchResult()
    for p in sorted(preds, key=lambda x: (-x.confidence, x.pred_id)):
        hit = next((lab for lab in vuln if lab["label_id"] not in used and label_matches(p, lab)), None)
        if hit is None:
            res.fp.append(p.pred_id)
        else:
            used.add(hit["label_id"])
            res.tp.append((p.pred_id, hit["label_id"]))
    res.fn = [lab["label_id"] for lab in vuln if lab["label_id"] not in used]
    return res


def default_decision_files(root: Path) -> list[Path]:
    """Every review-decision file whose n/fix verdicts exclude a draft from evaluation."""
    review = root / "data" / "review"
    not_label_reviews = ("tier_", "slice_audit_", "spotcheck_")  # other decision files share the suffix
    return [
        review / "ghera_decisions.round2.remapped.csv",
        *sorted(p for p in (review / "ai_claude").glob("*_decisions.csv")
                if not p.name.startswith(not_label_reviews)),
    ]


def load_eval_labels(
    root: Path, decisions: Iterable[Path] | None = None
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Best available labels: confirmed labels.jsonl + unreviewed drafts (drafts decided n/fix excluded).

    Returns (labels, counts by provenance)."""
    from egavd.dataset.apply_review import read_decisions

    rejected: set[str] = set()
    for d in default_decision_files(root) if decisions is None else decisions:
        if d.is_file():
            rejected |= {lid for lid, (dec, _c) in read_decisions(d).items() if dec in ("n", "fix")}
    confirmed: dict[str, dict[str, Any]] = {}
    conf_file = root / "data" / "labels.jsonl"
    if conf_file.is_file():
        confirmed = {lab["label_id"]: lab for lab in store.read_jsonl(conf_file, "label")}
    out = dict(confirmed)
    counts = {"confirmed": len(confirmed), "draft": 0, "excluded": 0}
    for name in LABEL_FILES:
        f = root / name
        if not f.is_file():
            continue
        for lab in store.read_jsonl(f, "label"):
            if lab["label_id"] in out:
                continue
            if lab["label_id"] in rejected:
                counts["excluded"] += 1
                continue
            out[lab["label_id"]] = lab
            counts["draft"] += 1
    return sorted(out.values(), key=lambda lab: lab["label_id"]), counts
