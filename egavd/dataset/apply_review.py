"""Turn human review decisions into confirmed labels.

``y`` -> the draft is copied into ``data/labels.jsonl`` with ``confirmed=true`` and ``labelled_by`` set to the
reviewer; ``n`` -> dropped; ``fix`` -> left out and reported so the draft can be corrected and re-reviewed.
Labels already in ``labels.jsonl`` with other IDs are kept; a re-reviewed ID replaces its old entry.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DECISIONS = frozenset({"y", "n", "fix"})
NOT_HUMAN = frozenset({"", "prefill", "ai", "gpt", "claude", "llm"})


@dataclass
class ApplyResult:
    labels: list[dict[str, Any]] = field(default_factory=list)
    confirmed: list[str] = field(default_factory=list)
    dropped: list[str] = field(default_factory=list)
    to_fix: list[tuple[str, str]] = field(default_factory=list)  # (label_id, comment)
    undecided: list[str] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)  # decision rows with no matching draft


def read_decisions(path: Path) -> dict[str, tuple[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    out: dict[str, tuple[str, str]] = {}
    for r in rows:
        lid = (r.get("label_id") or "").strip()
        dec = (r.get("decision") or "").strip().lower()
        if not lid:
            continue
        if dec and dec not in DECISIONS:
            raise ValueError(f"{path}: {lid}: decision must be y, n or fix, not {dec!r}")
        out[lid] = (dec, (r.get("comment") or "").strip())
    return out


REVIEW_METHODS = ("human", "ai", "ai_spotchecked")


def apply_review(drafts: list[dict[str, Any]], decisions: dict[str, tuple[str, str]], reviewer: str,
                 existing: list[dict[str, Any]] | None = None, method: str = "human") -> ApplyResult:
    """Apply decisions. ``method="ai"``: ``reviewer`` names the model (labelled_by ``ai:<model>``);
    ``human`` / ``ai_spotchecked``: ``reviewer`` is the human's initials."""
    if method not in REVIEW_METHODS:
        raise ValueError(f"method must be one of {REVIEW_METHODS}")
    who = reviewer.strip()
    if method == "ai":
        if not who:
            raise ValueError("name the AI model that reviewed, e.g. gpt-pro")
        who = who if who.startswith("ai:") else f"ai:{who}"
    elif who.lower() in NOT_HUMAN or who.startswith("ai:"):
        raise ValueError("reviewer must identify the human who made the decisions")
    res = ApplyResult()
    by_id = {d["label_id"]: d for d in drafts}
    res.unknown = sorted(set(decisions) - set(by_id))
    reviewed: set[str] = set()
    new: list[dict[str, Any]] = []
    for lid, draft in by_id.items():
        dec, comment = decisions.get(lid, ("", ""))
        if dec == "y":
            lab = dict(draft, confirmed=True, labelled_by=who, review_method=method)
            if comment:
                lab["notes"] = (lab.get("notes", "") + f" | review: {comment}")[:1000]
            new.append(lab)
            res.confirmed.append(lid)
        elif dec == "n":
            res.dropped.append(lid)
        elif dec == "fix":
            res.to_fix.append((lid, comment))
        else:
            res.undecided.append(lid)
            continue
        reviewed.add(lid)
    kept = [lab for lab in (existing or []) if lab["label_id"] not in reviewed]
    res.labels = sorted(kept + new,
                        key=lambda lab: (lab.get("family", ""), lab["apk_sha256"], lab["label_id"]))
    return res


def _content_key(lab: dict[str, Any]) -> tuple[Any, ...]:
    return (lab["apk_sha256"], lab["class_id"], tuple(lab.get("cwe") or ()), lab.get("component"),
            lab.get("method_signature"))


def remap_decisions(old_drafts: list[dict[str, Any]], decisions: dict[str, tuple[str, str]],
                    new_drafts: list[dict[str, Any]]) -> tuple[dict[str, tuple[str, str]], list[str]]:
    """Carry decisions to regenerated drafts with unchanged content. Returns (decisions, new/changed ids)."""
    by_key = {_content_key(d): decisions[d["label_id"]] for d in old_drafts if d["label_id"] in decisions}
    out: dict[str, tuple[str, str]] = {}
    fresh: list[str] = []
    for d in new_drafts:
        hit = by_key.get(_content_key(d))
        if hit is None:
            fresh.append(d["label_id"])
        else:
            out[d["label_id"]] = hit
    return out, fresh


def spotcheck_sample(labels: list[dict[str, Any]], fraction: float = 0.25) -> list[str]:
    """Deterministic, unbiased sample of AI-reviewed labels for the human spot-check.

    Labels are ranked by sha256(label_id) (not by anything a reviewer could choose) and the first
    ceil(fraction * n) are taken.
    """
    import hashlib
    import math

    ai = [lab["label_id"] for lab in labels if lab.get("review_method") == "ai"]
    ranked = sorted(ai, key=lambda lid: hashlib.sha256(lid.encode()).hexdigest())
    return sorted(ranked[:math.ceil(fraction * len(ranked))])


def apply_spotcheck(labels: list[dict[str, Any]], decisions: dict[str, tuple[str, str]], sample: list[str],
                    reviewer: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Human spot-check of AI-reviewed labels.

    ``y``: the label becomes ``review_method: ai_spotchecked`` with the human as ``labelled_by`` (the AI
    reviewer is kept in the notes). ``n`` / ``fix``: the label is left unchanged and listed as a disagreement
    to correct. Returns (labels, summary with the agreement rate over decided sample labels).
    """
    who = reviewer.strip()
    if not who or who.lower() in NOT_HUMAN or who.startswith("ai:"):
        raise ValueError("reviewer must identify the human who did the spot-check (initials)")
    in_sample = set(sample)
    agreed, disagreed, undecided = [], [], []
    out = []
    for lab in labels:
        lid = lab["label_id"]
        if lid in in_sample:
            dec, comment = decisions.get(lid, ("", ""))
            if dec == "y" and lab.get("review_method") == "ai":
                note = f" | spot-checked by {who} (AI review by {lab['labelled_by']})"
                if comment:
                    note += f": {comment}"
                lab = dict(lab, labelled_by=who, review_method="ai_spotchecked",
                           notes=(lab.get("notes", "") + note)[:1000])
                agreed.append(lid)
            elif dec == "y":
                agreed.append(lid)  # already applied earlier
            elif dec in ("n", "fix"):
                disagreed.append({"label_id": lid, "decision": dec, "comment": comment})
            else:
                undecided.append(lid)
        out.append(lab)
    decided = len(agreed) + len(disagreed)
    summary = {
        "reviewer": who,
        "sample_size": len(in_sample),
        "decided": decided,
        "agreed": len(agreed),
        "agreement_rate": round(len(agreed) / decided, 4) if decided else None,
        "disagreements": disagreed,
        "undecided": sorted(undecided),
        "unknown_ids": sorted(set(decisions) - in_sample),
    }
    return out, summary


TIERS = frozenset({"T1", "T2", "T3", "UNKNOWN"})


def read_tier_decisions(path: Path) -> dict[str, tuple[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    out: dict[str, tuple[str, str]] = {}
    for r in rows:
        lid = (r.get("label_id") or "").strip()
        tier = (r.get("decision") or "").strip().upper()
        if not lid or not tier:
            continue
        if tier not in TIERS:
            raise ValueError(f"{path}: {lid}: tier must be T1, T2, T3 or UNKNOWN, not {tier!r}")
        out[lid] = (tier, (r.get("comment") or "").strip())
    return out


def apply_tiers(labels: list[dict[str, Any]], decisions: dict[str, tuple[str, str]], reviewer: str
                ) -> tuple[list[dict[str, Any]], int]:
    """Set ``reachability_tier`` on vulnerable labels with a decision; the reviewer is noted. Returns
    (labels, number changed)."""
    who = reviewer.strip()
    if not who:
        raise ValueError("name who reviewed the tiers (initials, or ai:<model>)")
    changed = 0
    out = []
    for lab in labels:
        if lab["is_vulnerable"] and lab["label_id"] in decisions:
            tier, comment = decisions[lab["label_id"]]
            note = f" | tier {tier} reviewed by {who}" + (f": {comment}" if comment else "")
            lab = dict(lab, reachability_tier=tier, notes=(lab.get("notes", "") + note)[:1000])
            changed += 1
        out.append(lab)
    return out, changed
