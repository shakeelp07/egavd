from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from egavd import store
from egavd.config import load_config
from egavd.reasoning.judge import judge_candidate, render_prompt, request_schema
from egavd.reasoning.llm_client import LLMClient

ROOT = Path(__file__).parents[1]
CAND = {"candidate_id": "C-11111111-1", "apk_sha256": "1" * 64, "class_id": "weak_crypto", "producer": "semgrep",
        "rule_id": "weak-crypto-ecb", "sink_method": "<a.B: void f()>"}
SLICE = {"candidate_id": "C-11111111-1", "class_id": "weak_crypto", "deterministic_tier": "T2", "token_estimate": 50,
         "evidence": [{"id": "E1", "type": "code", "method": "<a.B: void f()>", "text": 'Cipher.getInstance("AES");'},
                      {"id": "E2", "type": "standard", "standard_ref": "CWE-327", "text": "CWE-327: Broken crypto"}]}
GOOD = {"candidate_id": "x", "verdict": "vulnerable", "cwe": "CWE-327", "masvs": None, "confidence": 0.9,
        "evidence_ids": ["E1"], "quotes": [{"evidence_id": "E1", "text": 'Cipher.getInstance("AES");'}],
        "taint_path": [], "reachability": {"tier": "T2", "agrees_with_deterministic": True, "downgrade_guard_id": None},
        "checks": {"sanitisation": "n/a", "permission_check": "n/a", "crypto_parameters": "AES default = ECB"},
        "reasoning": "ECB mode.", "patch_suggestion": None}


class FakeTransport:
    def __init__(self, replies: list[str]) -> None:
        self.replies = list(replies)
        self.calls: list[dict[str, Any]] = []
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **kw: Any) -> Any:
        self.calls.append(kw)
        text = self.replies.pop(0)
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=text))],
                               usage=SimpleNamespace(prompt_tokens=100, completion_tokens=20))


def _cfg(tmp_path: Path) -> Any:
    cfg = load_config(ROOT / "configs" / "default.yaml")
    return cfg.model_copy(update={"llm": cfg.llm.model_copy(update={"cache_dir": str(tmp_path / "cache")})})


def test_prompt_and_schema(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    p = render_prompt(CAND, SLICE, cfg)
    assert "[E1] (code · <a.B: void f()>)" in p and 'Cipher.getInstance("AES");' in p
    assert "[E2] CWE-327" in p and "deterministic tier is T2" in p and "CWE-327, CWE-321" in p
    assert "sanitisation or validation" in p
    abl = cfg.model_copy(update={"llm": cfg.llm.model_copy(update={"prompt_variant": "no_sanitisation"})})
    assert "sanitisation or validation" not in render_prompt(CAND, SLICE, abl)
    sch = request_schema()
    assert "pattern" not in json.dumps(sch) and sch["required"]


def test_judge_ok_and_cache(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    t = FakeTransport([json.dumps(GOOD)])
    j = judge_candidate(CAND, SLICE, LLMClient(cfg.llm, t), cfg)
    store.validate(j, "judgement")
    assert j["status"] == "ok" and j["parsed"]["candidate_id"] == "C-11111111-1" and j["attempts"] == 1
    assert t.calls[0]["response_format"]["type"] == "json_schema" and t.calls[0]["seed"] == 13
    j2 = judge_candidate(CAND, SLICE, LLMClient(cfg.llm, FakeTransport([])), cfg)  # served from the disk cache
    assert j2["parsed"] == j["parsed"] and j2["cache_key"] == j["cache_key"]


def test_judge_retries_then_parse_failed(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    t = FakeTransport(["not json", json.dumps(GOOD)])
    j = judge_candidate(CAND, SLICE, LLMClient(cfg.llm, t), cfg)
    assert j["status"] == "ok" and j["attempts"] == 2 and "invalid" in t.calls[1]["messages"][-1]["content"]
    bad = dict(GOOD, verdict="maybe")
    t2 = FakeTransport([json.dumps(bad), json.dumps(bad)])
    cfg2 = cfg.model_copy(update={"llm": cfg.llm.model_copy(update={"cache_dir": str(tmp_path / "c2")})})
    j2 = judge_candidate(CAND, SLICE, LLMClient(cfg2.llm, t2), cfg2)
    assert j2["status"] == "parse_failed" and j2["parsed"] is None and "verdict" in j2["error"]


def test_judge_records_transport_errors(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)

    class Boom:
        chat = SimpleNamespace(completions=SimpleNamespace(create=lambda **kw: (_ for _ in ()).throw(OSError("down"))))

    j = judge_candidate(CAND, SLICE, LLMClient(cfg.llm, Boom()), cfg)
    assert j["status"] == "llm_error" and "down" in j["error"]
    store.validate(j, "judgement")


def test_request_schema_restricts_ids_to_the_slice() -> None:
    sch = request_schema(SLICE)
    p = sch["properties"]
    assert p["evidence_ids"]["items"]["enum"] == ["E1", "E2"] and p["evidence_ids"]["maxItems"] == 2
    assert p["taint_path"]["items"]["enum"] == ["E1"]  # only taint/code evidence
    assert p["reachability"]["properties"]["downgrade_guard_id"] == {"type": "null"}  # no guard in this slice
    assert p["quotes"]["items"]["properties"]["evidence_id"]["enum"] == ["E1", "E2"]


def test_group_judging_shares_slice_and_judgement(tmp_path: Path) -> None:
    from egavd.reasoning.judge import judgement_groups, run_judging
    from egavd.store import RunPaths

    cfg = _cfg(tmp_path)
    p = RunPaths(tmp_path / "run").apk("1" * 64)
    c1 = dict(CAND, candidate_id="C-11111111-1", producer="semgrep")
    c2 = dict(CAND, candidate_id="C-11111111-2", producer="flowdroid")  # richer -> representative
    store.write_jsonl(p.candidates, [c1, c2], "candidate")
    for cid in ("C-11111111-1", "C-11111111-2"):
        store.write_json(p.slice(cid), dict(SLICE, candidate_id=cid), "slice")
    assert [c["candidate_id"] for c in judgement_groups([c1, c2])[0]] == ["C-11111111-2", "C-11111111-1"]
    t = FakeTransport([json.dumps(GOOD)])
    counts = run_judging(p, cfg, LLMClient(cfg.llm, t))
    assert counts["ok"] == 1 and counts["shared"] == 1 and len(t.calls) == 1
    m = store.read_json(p.judgement("C-11111111-1"), "judgement")
    assert m["shared_from"] == "C-11111111-2" and m["parsed"]["candidate_id"] == "C-11111111-1"
    assert store.read_json(p.slice("C-11111111-1"), "slice")["candidate_id"] == "C-11111111-1"
