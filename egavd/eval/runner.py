"""Evaluate systems and baselines on a split and write results/<config>/<date>/ (M8)."""

from __future__ import annotations

import json
from collections import Counter
from datetime import date
from pathlib import Path
from typing import Any

from egavd import store
from egavd.eval.match import Pred, from_candidate, load_eval_labels
from egavd.eval.metrics import detection, faithfulness, precision_at_k, root_cause_accuracy, tier_metrics
from egavd.extract.pipeline import read_status
from egavd.models import Manifest
from egavd.reachability.manifest_resolver import resolve_manifest
from egavd.store import REPO_ROOT, RunPaths

DECISIONS = (REPO_ROOT / "data" / "review" / "ghera_decisions.round2.remapped.csv",)


def _apk_data(run: RunPaths, sha: str) -> dict[str, Any]:
    p = run.apk(sha)
    d: dict[str, Any] = {
        "cands": [],
        "tiers": {},
        "verified": [],
        "rejected": [],
        "judged": 0,
        "llm": {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "seconds": 0.0},
        "slices": {},
        "status": read_status(p),
        "entry": set(),
    }
    if p.candidates.is_file():
        d["cands"] = store.read_jsonl(p.candidates, "candidate")
    if p.reachability.is_file():
        d["tiers"] = {r["candidate_id"]: r["tier"] for r in store.read_jsonl(p.reachability, "reachability")}
    if p.findings_verified.is_file():
        d["verified"] = store.read_jsonl(p.findings_verified, "verified_finding")
    if p.findings_rejected.is_file():
        d["rejected"] = store.read_jsonl(p.findings_rejected, "verified_finding")
    for c in d["cands"]:
        jf = p.judgement(c["candidate_id"])
        if jf.is_file():
            d["judged"] += 1
            j = store.read_json(jf, "judgement")
            if not j.get("shared_from"):  # count each real model call once
                d["llm"]["calls"] += 1
                d["llm"]["prompt_tokens"] += j.get("prompt_tokens") or 0
                d["llm"]["completion_tokens"] += j.get("completion_tokens") or 0
                d["llm"]["seconds"] += j.get("duration_s") or 0.0
        sf = p.slice(c["candidate_id"])
        if sf.is_file():
            d["slices"][c["candidate_id"]] = store.read_json(sf, "slice")
    if p.manifest_json.is_file():
        m = Manifest.model_validate(store.read_json(p.manifest_json, "manifest"))
        d["entry"] = {rc.name for rc in resolve_manifest(m) if rc.is_entry_point}
    return d


def evaluate(run_root: Path, shas: list[str], split: str) -> dict[str, Any]:
    run = RunPaths(run_root)
    labels_all, provenance = load_eval_labels(REPO_ROOT)
    sset = set(shas)
    labels = [lab for lab in labels_all if lab["apk_sha256"] in sset]
    data = {sha: _apk_data(run, sha) for sha in shas}
    analysed = [
        s
        for s in shas
        if data[s]["status"] and data[s]["status"]["stages"].get("candidates", {}).get("usable")
    ]
    judged_full = [s for s in analysed if data[s]["cands"] and data[s]["judged"] == len(data[s]["cands"])]
    judged_full += [s for s in analysed if not data[s]["cands"]]

    def preds_for(system: str, apks: list[str]) -> tuple[list[Pred], dict[str, str]]:
        out: list[Pred] = []
        tiers: dict[str, str] = {}
        for s in apks:
            d = data[s]
            if system == "OURS":
                cand_by = {c["candidate_id"]: c for c in d["cands"]}
                for rec in d["verified"]:
                    f = rec["finding"]
                    if f["verdict"] == "vulnerable" and f["candidate_id"] in cand_by:
                        base = from_candidate(cand_by[f["candidate_id"]])
                        out.append(
                            Pred(
                                base.pred_id,
                                base.apk_sha256,
                                base.class_id,
                                base.method,
                                base.component,
                                base.sink_api,
                                float(f["confidence"]),
                            )
                        )
                        tiers[base.pred_id] = f["reachability"]["tier"]
                continue
            for c in d["cands"]:
                if system == "B2" and c["producer"] not in ("flowdroid", "manifest_rules"):
                    continue
                if system == "B3" and c["producer"] != "semgrep":
                    continue
                out.append(from_candidate(c))
                tiers[c["candidate_id"]] = d["tiers"].get(c["candidate_id"], "UNKNOWN")
        return out, tiers

    def label_subset(apks: list[str]) -> list[dict[str, Any]]:
        a = set(apks)
        return [lab for lab in labels if lab["apk_sha256"] in a]

    results: dict[str, Any] = {
        "split": split,
        "label_provenance": provenance,
        "apks": {"in_split": len(shas), "analysed": len(analysed), "fully_judged": len(judged_full)},
        "labels": {
            "vulnerable": sum(lab["is_vulnerable"] for lab in labels),
            "secure_twin": sum(not lab["is_vulnerable"] for lab in labels),
        },
        "systems": {},
        "judged_subset": {},
    }
    for system in ("ALL", "B2", "B3"):
        preds, tiers = preds_for(system, analysed)
        det = detection(preds, label_subset(analysed))
        tp_ids = {pid for pid, _ in det["matches"]}
        results["systems"][system] = {k: v for k, v in det.items() if k != "matches"} | {
            "predictions": len(preds),
            "precision_at_k": precision_at_k(preds, tiers, tp_ids),
        }
    # fair comparison on APKs whose candidates were all judged
    if judged_full:
        lab_sub = label_subset(judged_full)
        for system in ("ALL", "B2", "B3", "OURS"):
            preds, tiers = preds_for(system, judged_full)
            det = detection(preds, lab_sub)
            tp_ids = {pid for pid, _ in det["matches"]}
            entry = {k: v for k, v in det.items() if k != "matches"} | {
                "predictions": len(preds),
                "precision_at_k": precision_at_k(preds, tiers, tp_ids),
            }
            if system == "OURS":
                recs = [r for s in judged_full for r in data[s]["verified"] + data[s]["rejected"]]
                slices = {cid: sl for s in judged_full for cid, sl in data[s]["slices"].items()}
                entry["faithfulness"] = faithfulness(recs, slices)
                findings = {
                    r["finding"]["candidate_id"]: r["finding"]
                    for s in judged_full
                    for r in data[s]["verified"]
                }
                entry["root_cause_accuracy"] = root_cause_accuracy(
                    det["matches"], findings, slices, {lab["label_id"]: lab for lab in lab_sub}
                )
            results["judged_subset"][system] = entry
    # reachability: deterministic tiers vs reference tiers on matched labels (ALL candidates)
    preds, tiers = preds_for("ALL", analysed)
    det = detection(preds, label_subset(analysed))
    lab_by = {lab["label_id"]: lab for lab in labels}
    comp_of = {c["candidate_id"]: c.get("component") for s in analysed for c in data[s]["cands"]}
    entry_of = {c["candidate_id"]: data[s]["entry"] for s in analysed for c in data[s]["cands"]}
    ref: list[tuple[str, str, str]] = [
        (str(lab_by[lid]["reachability_tier"]), tiers.get(cid, "UNKNOWN"), cid)
        for cid, lid in det["matches"]
        if lab_by[lid].get("reachability_tier")
    ]
    results["reachability"] = {
        "deterministic": tier_metrics((r, p) for r, p, _ in ref),
        "naive_exported_baseline": tier_metrics(
            (r, "T2" if comp_of.get(cid) in entry_of.get(cid, set()) else "T3") for r, _p, cid in ref
        ),
        "note": "reference = label reachability_tier (only labels whose tier was set by the tier review)",
    }
    results["cost"] = cost(data, analysed)
    return results


def cost(data: dict[str, dict[str, Any]], apks: list[str]) -> dict[str, Any]:
    secs: dict[str, list[float]] = {}
    timeouts: Counter[str] = Counter()
    llm = {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0, "seconds": 0.0}
    for s in apks:
        for k in llm:
            llm[k] += data[s].get("llm", {}).get(k, 0)
        st = data[s]["status"] or {}
        for name, stage in st.get("stages", {}).items():
            if isinstance(stage.get("duration_s"), int | float):
                secs.setdefault(name, []).append(float(stage["duration_s"]))
            if stage.get("timed_out"):
                timeouts[name] += 1
    out = {f"mean_seconds_{k}": round(sum(v) / len(v), 2) for k, v in sorted(secs.items())}
    out["flowdroid_timeout_rate"] = round(timeouts["flowdroid"] / len(apks), 4) if apks else 0.0
    out["llm_calls"] = int(llm["calls"])
    out["llm_tokens_total"] = int(llm["prompt_tokens"] + llm["completion_tokens"])
    out["llm_prompt_tokens"] = int(llm["prompt_tokens"])
    out["llm_completion_tokens"] = int(llm["completion_tokens"])
    out["llm_mean_seconds_per_call"] = round(llm["seconds"] / llm["calls"], 2) if llm["calls"] else 0.0
    return out


def write_results(results: dict[str, Any], config_name: str, out_root: Path = REPO_ROOT / "results") -> Path:
    out = out_root / config_name / date.today().isoformat()
    out.mkdir(parents=True, exist_ok=True)
    (out / f"metrics_{results['split']}.json").write_text(
        json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
    )
    (out / f"tables_{results['split']}.md").write_text(render_tables(results), encoding="utf-8", newline="\n")
    return out


def render_tables(r: dict[str, Any]) -> str:
    lines = [
        f"# Results ({r['split']})",
        "",
        f"APKs: {r['apks']}; labels: {r['labels']}; label provenance: {r['label_provenance']}",
        "",
        "## Detection (all analysed APKs, deterministic systems)",
        "",
        "| system | predictions | P | R | F1 | macro-F1 | FPR secure twins |",
        "|---|---|---|---|---|---|---|",
    ]
    for name, s in r["systems"].items():
        m = s["micro"]
        lines.append(
            f"| {name} | {s['predictions']} | {m['precision']} | {m['recall']} | {m['f1']} | "
            f"{s['macro']['f1']} | {s['fpr_secure_twins']} |"
        )
    if r["judged_subset"]:
        lines += [
            "",
            "## Fully judged APKs (OURS vs baselines on the same APKs)",
            "",
            "| system | predictions | P | R | F1 | macro-F1 | FPR secure twins |",
            "|---|---|---|---|---|---|---|",
        ]
        for name, s in r["judged_subset"].items():
            m = s["micro"]
            lines.append(
                f"| {name} | {s['predictions']} | {m['precision']} | {m['recall']} | {m['f1']} | "
                f"{s['macro']['f1']} | {s['fpr_secure_twins']} |"
            )
        ours = r["judged_subset"].get("OURS", {})
        if ours.get("faithfulness"):
            lines += [
                "",
                f"Faithfulness (OURS): {ours['faithfulness']}; root-cause accuracy: "
                f"{ours.get('root_cause_accuracy')}",
            ]
    rt = r["reachability"]
    lines += [
        "",
        "## Reachability (matched labels with a reviewed tier)",
        "",
        f"deterministic: {rt['deterministic']}",
        "",
        f"naive exported=>reachable: {rt['naive_exported_baseline']}",
        "",
        "## Cost",
        "",
        f"{r['cost']}",
        "",
    ]
    return "\n".join(lines)
