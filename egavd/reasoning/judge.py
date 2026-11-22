"""LLM judge: render the prompt from a slice, call the model, validate the finding (M6)."""

from __future__ import annotations

import copy
import json
import logging
import re
from pathlib import Path
from typing import Any

import chevron

from egavd import store
from egavd.config import Config
from egavd.reasoning.llm_client import LLMClient
from egavd.store import ApkPaths, SchemaValidationError

log = logging.getLogger(__name__)
PROMPT = Path(__file__).parent / "prompts" / "judge.md"
STRIP_KEYS = {
    "pattern",
    "maxLength",
    "minLength",
    "minItems",
    "maxItems",
    "$schema",
    "$id",
    "title",
    "description",
    "minimum",
    "maximum",
}


def request_schema(sl: dict[str, Any] | None = None) -> dict[str, Any]:
    """finding.schema.json for constrained decoding.

    Keywords decoders handle poorly are removed (the reply is validated against the full schema afterwards).
    With a slice, every evidence-id field becomes an enum of the ids that slice actually issued (taint_path:
    taint_step/code ids only; downgrade_guard_id: guard ids only), so the model can only cite real ids
    (docs/DECISIONS.md). The verifier is unchanged.
    """
    spec = json.loads((store.schemas_dir() / "finding.schema.json").read_text(encoding="utf-8"))

    def strip(node: Any) -> Any:
        if isinstance(node, dict):
            return {k: strip(v) for k, v in node.items() if k not in STRIP_KEYS}
        if isinstance(node, list):
            return [strip(x) for x in node]
        return node

    out: dict[str, Any] = strip(copy.deepcopy(spec))
    if sl is None:
        return out
    ids = [e["id"] for e in sl["evidence"]]
    taint_ids = [e["id"] for e in sl["evidence"] if e["type"] in ("taint_step", "code")]
    guard_ids = [e["id"] for e in sl["evidence"] if e["type"] == "guard"]
    props = out["properties"]
    # maxItems bounds arrays: small models otherwise loop ("E1", "E1", ...) until max_tokens
    props["evidence_ids"] = {
        "type": "array",
        "items": {"type": "string", "enum": ids},
        "minItems": 1,
        "maxItems": len(ids),
    }
    props["quotes"]["items"]["properties"]["evidence_id"] = {"type": "string", "enum": ids}
    props["quotes"]["maxItems"] = 4
    props["taint_path"] = (
        {"type": "array", "items": {"type": "string", "enum": taint_ids}, "maxItems": len(taint_ids)}
        if taint_ids
        else {"type": "array", "items": {"type": "string", "enum": ["none"]}, "maxItems": 1}
    )
    rp = props["reachability"]["properties"]
    rp["downgrade_guard_id"] = (
        {"type": ["string", "null"], "enum": [*guard_ids, None]} if guard_ids else {"type": "null"}
    )
    # reason first, decide last: constrained decoding emits keys in schema order
    order = [
        "candidate_id",
        "checks",
        "reasoning",
        "evidence_ids",
        "quotes",
        "taint_path",
        "reachability",
        "cwe",
        "masvs",
        "verdict",
        "confidence",
        "patch_suggestion",
    ]
    out["properties"] = {k: props[k] for k in order if k in props} | {
        k: v for k, v in props.items() if k not in order
    }
    return out


def render_prompt(cand: dict[str, Any], sl: dict[str, Any], cfg: Config) -> str:
    template = PROMPT.read_text(encoding="utf-8")
    if cfg.llm.prompt_variant == "no_sanitisation":  # ablation: drop the "check before vulnerable" rule
        template = re.sub(r"\n3\. Before saying \"vulnerable\".*?(?=\n4\. )", "", template, flags=re.S)
    evidence = [e for e in sl["evidence"] if e["type"] != "standard"]
    standards = [e for e in sl["evidence"] if e["type"] == "standard"]
    body = chevron.render(
        template,
        {
            "candidate_id": cand["candidate_id"],
            "class_id": cand["class_id"],
            "allowed_cwes": ", ".join(cfg.classes.get(cand["class_id"], [])),
            "producer": cand["producer"],
            "rule_id": cand.get("rule_id") or "-",
            "deterministic_tier": sl["deterministic_tier"],
            "evidence": evidence,
            "standards": standards,
        },
    )
    return body + (
        "\nKeep `reasoning` under 400 characters and `patch_suggestion` under 300. "
        "Use evidence ids exactly as written (E1, E2, ...).\n"
    )


def parse_finding(text: str, candidate_id: str) -> dict[str, Any]:
    """JSON -> validated finding. The candidate id is the one we asked about (models often omit it)."""
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        raise ValueError("no JSON object in the response")
    data = json.loads(m.group(0))
    if not isinstance(data, dict):
        raise ValueError("response is not a JSON object")
    data["candidate_id"] = candidate_id
    if isinstance(data.get("taint_path"), list):
        data["taint_path"] = [x for x in data["taint_path"] if x != "none"]
    return store.validate(data, "finding")


def judge_candidate(
    cand: dict[str, Any], sl: dict[str, Any], client: LLMClient, cfg: Config
) -> dict[str, Any]:
    prompt = render_prompt(cand, sl, cfg)
    messages = [
        {"role": "system", "content": "You are a precise Android security auditor. Output JSON only."},
        {"role": "user", "content": prompt},
    ]
    schema = request_schema(sl)
    base = {"candidate_id": cand["candidate_id"], "model": cfg.llm.model}
    attempts = 0
    last_err = ""
    raw = ""
    resp = None
    for attempt in range(cfg.llm.retries_on_invalid_json + 1):
        attempts = attempt + 1
        try:
            resp = client.complete(messages, schema)
        except Exception as exc:  # network / server errors: record, never crash the batch
            return {
                **base,
                "status": "llm_error",
                "raw_response": raw,
                "parsed": None,
                "error": f"{type(exc).__name__}: {exc}"[-1000:],
                "cache_key": None,
                "attempts": attempts,
            }
        raw = resp.text
        try:
            finding = parse_finding(raw, cand["candidate_id"])
            return {
                **base,
                "status": "ok",
                "raw_response": raw,
                "parsed": finding,
                "error": None,
                "cache_key": resp.cache_key,
                "attempts": attempts,
                "prompt_tokens": resp.prompt_tokens,
                "completion_tokens": resp.completion_tokens,
                "duration_s": resp.duration_s,
            }
        except (ValueError, SchemaValidationError) as exc:
            last_err = str(exc)[:800]
            messages = messages + [
                {"role": "assistant", "content": raw},
                {
                    "role": "user",
                    "content": f"Your JSON was invalid: {last_err}. Return corrected JSON only.",
                },
            ]
    return {
        **base,
        "status": "parse_failed",
        "raw_response": raw,
        "parsed": None,
        "error": last_err,
        "cache_key": resp.cache_key if resp else None,
        "attempts": attempts,
        "prompt_tokens": resp.prompt_tokens if resp else None,
        "completion_tokens": resp.completion_tokens if resp else None,
        "duration_s": resp.duration_s if resp else None,
    }


PRODUCER_RANK = {"flowdroid": 0, "semgrep": 1, "manifest_rules": 2}


def judgement_groups(cands: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Candidates sharing (class, sink method, component); representative (richest evidence) first."""
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for c in cands:
        groups.setdefault((c["class_id"], c.get("sink_method"), c.get("component")), []).append(c)
    out = []
    for members in groups.values():
        members.sort(key=lambda c: (PRODUCER_RANK.get(c["producer"], 9), c["candidate_id"]))
        out.append(members)
    return sorted(out, key=lambda g: g[0]["candidate_id"])


def run_judging(paths: ApkPaths, cfg: Config, client: LLMClient, force: bool = False) -> dict[str, int]:
    """Judge one representative per group; copy its slice and judgement to the other members."""
    counts = {"ok": 0, "parse_failed": 0, "llm_error": 0, "skipped": 0, "shared": 0}
    if not paths.candidates.is_file():
        return counts
    for members in judgement_groups(store.read_jsonl(paths.candidates, "candidate")):
        rep = members[0]
        cid = rep["candidate_id"]
        out = paths.judgement(cid)
        sf = paths.slice(cid)
        if not sf.is_file():
            continue
        sl = store.read_json(sf, "slice")
        if out.is_file() and not force and store.read_json(out, "judgement")["status"] == "ok":
            j = store.read_json(out, "judgement")
            counts["skipped"] += 1
        else:
            j = judge_candidate(rep, sl, client, cfg)
            store.write_json(out, j, "judgement")
            counts[j["status"]] += 1
            log.info(
                "%s %s -> %s (+%d shared)",
                cid,
                rep["class_id"],
                j["parsed"]["verdict"] if j["parsed"] else j["status"],
                len(members) - 1,
            )
        for m in members[1:]:
            mid = m["candidate_id"]
            store.write_json(paths.slice(mid), {**sl, "candidate_id": mid}, "slice")
            parsed = {**j["parsed"], "candidate_id": mid} if j["parsed"] else None
            store.write_json(
                paths.judgement(mid),
                {**j, "candidate_id": mid, "parsed": parsed, "shared_from": cid},
                "judgement",
            )
            counts["shared"] += 1
    return counts
