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


def request_schema() -> dict[str, Any]:
    """finding.schema.json without keywords constrained decoders handle poorly (validated afterwards)."""
    spec = json.loads((store.schemas_dir() / "finding.schema.json").read_text(encoding="utf-8"))

    def strip(node: Any) -> Any:
        if isinstance(node, dict):
            return {k: strip(v) for k, v in node.items() if k not in STRIP_KEYS}
        if isinstance(node, list):
            return [strip(x) for x in node]
        return node

    return strip(copy.deepcopy(spec))  # type: ignore[no-any-return]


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
    return store.validate(data, "finding")


def judge_candidate(
    cand: dict[str, Any], sl: dict[str, Any], client: LLMClient, cfg: Config
) -> dict[str, Any]:
    prompt = render_prompt(cand, sl, cfg)
    messages = [
        {"role": "system", "content": "You are a precise Android security auditor. Output JSON only."},
        {"role": "user", "content": prompt},
    ]
    schema = request_schema()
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


def run_judging(paths: ApkPaths, cfg: Config, client: LLMClient, force: bool = False) -> dict[str, int]:
    counts = {"ok": 0, "parse_failed": 0, "llm_error": 0, "skipped": 0}
    if not paths.candidates.is_file():
        return counts
    for cand in store.read_jsonl(paths.candidates, "candidate"):
        cid = cand["candidate_id"]
        out = paths.judgement(cid)
        if out.is_file() and not force:
            prev = store.read_json(out, "judgement")
            if prev["status"] == "ok":
                counts["skipped"] += 1
                continue
        sf = paths.slice(cid)
        if not sf.is_file():
            continue
        j = judge_candidate(cand, store.read_json(sf, "slice"), client, cfg)
        store.write_json(out, j, "judgement")
        counts[j["status"]] += 1
        log.info("%s %s -> %s", cid, cand["class_id"], j["parsed"]["verdict"] if j["parsed"] else j["status"])
    return counts
