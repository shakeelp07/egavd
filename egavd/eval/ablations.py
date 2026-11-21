"""Ablation runner driven by configs/ablations.yaml (M8; design in docs/DECISIONS.md)."""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from egavd import store
from egavd.config import Config, load_ablations
from egavd.eval.match import Pred, from_candidate, match
from egavd.grounding.rag import default_retriever
from egavd.grounding.slicer import ApkContext, build_slice
from egavd.reasoning.judge import judge_candidate
from egavd.reasoning.llm_client import LLMClient
from egavd.store import ApkPaths, RunPaths
from egavd.verify.citation_verifier import ArtifactStore, verify

log = logging.getLogger(__name__)
REUSE_JUDGEMENTS = frozenset({"full", "no_verifier", "no_reachability"})


@dataclass(frozen=True)
class AblationPaths(ApkPaths):
    """Same artifacts/candidates/reachability; slices, judgements and findings under ablations/<name>/."""

    name: str = "full"

    @property
    def _base(self) -> Path:
        return self.root if self.name == "full" else self.root / "ablations" / self.name

    def slice(self, candidate_id: str) -> Path:
        return self._base / "slices" / f"{candidate_id}.json"

    def judgement(self, candidate_id: str) -> Path:
        return self._base / "judgements" / f"{candidate_id}.json"


def subsample(candidate_ids: Iterable[str], n: int) -> list[str]:
    ranked = sorted(set(candidate_ids), key=lambda c: hashlib.sha256(c.encode()).hexdigest())
    return sorted(ranked[:n])


def mcnemar(full_hits: set[str], abl_hits: set[str], label_ids: Iterable[str]) -> dict[str, Any]:
    """Exact McNemar on per-label TP/FN. b = full only, c = ablation only."""
    from scipy.stats import binomtest

    labels = set(label_ids)
    b = len((full_hits - abl_hits) & labels)
    c = len((abl_hits - full_hits) & labels)
    p = binomtest(min(b, c), b + c, 0.5).pvalue if b + c else 1.0
    return {"full_only": b, "ablation_only": c, "p_value": round(float(p), 4)}


def run_one(
    name: str, cfg: Config, run: RunPaths, sha: str, cand_ids: set[str] | None, client: LLMClient | None
) -> list[dict[str, Any]]:
    """Slice/judge/verify one APK under ablation ``name``; returns parsed findings with verification."""
    base = run.apk(sha)
    paths = AblationPaths(base.root, name)
    if not base.candidates.is_file():
        return []
    cands = [
        c
        for c in store.read_jsonl(base.candidates, "candidate")
        if cand_ids is None or c["candidate_id"] in cand_ids
    ]
    reach = {}
    if base.reachability.is_file() and cfg.reachability.enabled:
        reach = {r["candidate_id"]: r for r in store.read_jsonl(base.reachability, "reachability")}
    st = ArtifactStore.load(base, cfg.classes)
    ctx = ApkContext.load(base) if name not in REUSE_JUDGEMENTS else None
    retriever = default_retriever(cfg.grounding.rag.corpus_dir) if cfg.grounding.rag.enabled else None
    out = []
    for c in cands:
        cid = c["candidate_id"]
        if name in REUSE_JUDGEMENTS:
            jf, sf = base.judgement(cid), base.slice(cid)
            if not (jf.is_file() and sf.is_file()):
                continue
            j, sl = store.read_json(jf, "judgement"), store.read_json(sf, "slice")
        else:
            assert ctx is not None and client is not None
            sl = build_slice(c, ctx, reach.get(cid), cfg, retriever)
            store.write_json(paths.slice(cid), sl, "slice")
            jf = paths.judgement(cid)
            j = store.read_json(jf, "judgement") if jf.is_file() else judge_candidate(c, sl, client, cfg)
            store.write_json(jf, j, "judgement")
        if j["status"] != "ok" or not j["parsed"]:
            continue
        f = dict(j["parsed"])
        if name == "no_reachability":
            sl = dict(sl, deterministic_tier="UNKNOWN")
            f["reachability"] = {
                **f["reachability"],
                "tier": "UNKNOWN",
                "agrees_with_deterministic": True,
                "downgrade_guard_id": None,
            }
        v = verify(f, sl, st, tuple(cfg.verify.soft_checks))
        keep = v["verified"] or not cfg.verify.enabled
        out.append({"candidate": c, "finding": f, "verification": v, "kept": keep})
    return out


def score(results: list[dict[str, Any]], labels: list[dict[str, Any]]) -> tuple[dict[str, Any], set[str]]:
    preds = []
    for r in results:
        if r["kept"] and r["finding"]["verdict"] == "vulnerable":
            p = from_candidate(r["candidate"])
            preds.append(
                Pred(
                    p.pred_id,
                    p.apk_sha256,
                    p.class_id,
                    p.method,
                    p.component,
                    p.sink_api,
                    float(r["finding"]["confidence"]),
                )
            )
    res = match(preds, labels)
    tp, fp, fn = len(res.tp), len(res.fp), len(res.fn)
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    halluc = sum(1 for r in results if r["verification"]["hard_failed"]) / len(results) if results else None
    return (
        {
            "findings": len(results),
            "predictions": len(preds),
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "hallucination_rate": round(halluc, 4) if halluc is not None else None,
        },
        {lid for _, lid in res.tp},
    )


def run_ablations(
    ablations_file: Path,
    run_root: Path,
    shas: list[str],
    labels: list[dict[str, Any]],
    n_sub: int = 30,
    only: Iterable[str] | None = None,
) -> dict[str, Any]:
    cfgs = load_ablations(ablations_file)
    run = RunPaths(run_root)
    all_cids = [
        c["candidate_id"]
        for sha in shas
        if run.apk(sha).candidates.is_file()
        for c in store.read_jsonl(run.apk(sha).candidates, "candidate")
    ]
    sub = set(subsample(all_cids, n_sub))
    sub_shas = sorted({sha for sha in shas if any(c.startswith(f"C-{sha[:8]}-") for c in sub)})
    sub_labels = [lab for lab in labels if lab["apk_sha256"] in set(sub_shas)]
    out: dict[str, Any] = {
        "subsample_candidates": len(sub),
        "subsample_apks": len(sub_shas),
        "subsample_labels": sum(lab["is_vulnerable"] for lab in sub_labels),
        "ablations": {},
    }
    full_res = [r for sha in sub_shas for r in run_one("full", cfgs["full"], run, sha, sub, None)]
    full_score, full_hits = score(full_res, sub_labels)
    out["ablations"]["full"] = full_score
    for name, cfg in cfgs.items():
        if name == "full" or (only and name not in only):
            continue
        client = None if name in REUSE_JUDGEMENTS else LLMClient(cfg.llm)
        if name == "api_model" and cfg.llm.model == "CHANGE_ME":
            out["ablations"][name] = {"skipped": "no hosted model configured"}
            continue
        try:
            res = [r for sha in sub_shas for r in run_one(name, cfg, run, sha, sub, client)]
        except Exception as exc:  # an LLM outage must not lose the other ablations
            log.exception("ablation %s failed", name)
            out["ablations"][name] = {"error": f"{type(exc).__name__}: {exc}"[-500:]}
            continue
        sc, hits = score(res, sub_labels)
        sc["mcnemar_vs_full"] = mcnemar(
            full_hits, hits, [lab["label_id"] for lab in sub_labels if lab["is_vulnerable"]]
        )
        out["ablations"][name] = sc
    return out
