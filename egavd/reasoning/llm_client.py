"""The one place that talks to an LLM (CLAUDE.md): OpenAI-compatible endpoint (vLLM/Ollama) or a hosted API.

Every call is cached on disk, keyed by sha256(model, messages, params, schema), so reruns are free and
deterministic. Requests have a hard timeout (golden rule 6).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from egavd.config import LlmCfg
from egavd.store import REPO_ROOT

log = logging.getLogger(__name__)
REQUEST_TIMEOUT_S = 900
SEED = 13


@dataclass(frozen=True)
class LLMResponse:
    text: str
    cache_key: str
    cached: bool
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    duration_s: float = 0.0


def cache_key(
    model: str, messages: list[dict[str, str]], params: dict[str, Any], schema: dict[str, Any] | None
) -> str:
    blob = json.dumps(
        {"model": model, "messages": messages, "params": params, "schema": schema},
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(blob.encode()).hexdigest()


class LLMClient:
    def __init__(self, cfg: LlmCfg, transport: Any = None):
        self.cfg = cfg
        cdir = Path(cfg.cache_dir)
        self.cache_dir = cdir if cdir.is_absolute() else REPO_ROOT / cdir
        self._client = transport

    def _transport(self) -> Any:
        if self._client is None:
            from openai import OpenAI

            if self.cfg.provider == "hosted":
                self._client = OpenAI(
                    api_key=os.environ.get("OPENAI_API_KEY"),
                    base_url=self.cfg.base_url,
                    timeout=REQUEST_TIMEOUT_S,
                )
            else:
                self._client = OpenAI(
                    base_url=self.cfg.base_url,
                    api_key=os.environ.get("LLM_API_KEY", "local"),
                    timeout=REQUEST_TIMEOUT_S,
                )
        return self._client

    def params(self) -> dict[str, Any]:
        return {"temperature": self.cfg.temperature, "max_tokens": self.cfg.max_tokens, "seed": SEED}

    def complete(self, messages: list[dict[str, str]], schema: dict[str, Any] | None = None) -> LLMResponse:
        params = self.params()
        key = cache_key(self.cfg.model, messages, params, schema if self.cfg.structured_output else None)
        f = self.cache_dir / f"{key}.json"
        if f.is_file():
            d = json.loads(f.read_text(encoding="utf-8"))
            return LLMResponse(
                d["text"],
                key,
                True,
                d.get("prompt_tokens"),
                d.get("completion_tokens"),
                d.get("duration_s", 0.0),
            )
        kwargs: dict[str, Any] = {"model": self.cfg.model, "messages": messages, **params}
        if schema is not None and self.cfg.structured_output:
            kwargs["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "finding", "schema": schema, "strict": True},
            }
        start = time.monotonic()
        resp = self._transport().chat.completions.create(**kwargs)
        dur = time.monotonic() - start
        text = resp.choices[0].message.content or ""
        usage = getattr(resp, "usage", None)
        out = LLMResponse(
            text,
            key,
            False,
            getattr(usage, "prompt_tokens", None),
            getattr(usage, "completion_tokens", None),
            round(dur, 2),
        )
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        tmp = f.with_suffix(".tmp")
        tmp.write_text(
            json.dumps(
                {
                    "model": self.cfg.model,
                    "text": text,
                    "prompt_tokens": out.prompt_tokens,
                    "completion_tokens": out.completion_tokens,
                    "duration_s": out.duration_s,
                },
                sort_keys=True,
            ),
            encoding="utf-8",
        )
        os.replace(tmp, f)
        return out
