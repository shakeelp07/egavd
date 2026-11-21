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


def apply_review(drafts: list[dict[str, Any]], decisions: dict[str, tuple[str, str]], reviewer: str,
                 existing: list[dict[str, Any]] | None = None) -> ApplyResult:
    who = reviewer.strip()
    if who.lower() in NOT_HUMAN:
        raise ValueError("reviewer must identify the human who made the decisions")
    res = ApplyResult()
    by_id = {d["label_id"]: d for d in drafts}
    res.unknown = sorted(set(decisions) - set(by_id))
    reviewed: set[str] = set()
    new: list[dict[str, Any]] = []
    for lid, draft in by_id.items():
        dec, comment = decisions.get(lid, ("", ""))
        if dec == "y":
            lab = dict(draft, confirmed=True, labelled_by=who)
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
