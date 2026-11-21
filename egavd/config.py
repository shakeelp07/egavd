"""Load and validate run configs (``configs/*.yaml``). Unknown keys anywhere are an error."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError


class ConfigError(ValueError):
    """Raised when a config file is missing, unparsable, or fails validation."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


Timeout = Field(gt=0, description="seconds")


class RunCfg(_Strict):
    workers: int = Field(ge=1)
    seed: int


class JadxCfg(_Strict):
    timeout_s: int = Timeout
    args: list[str] = Field(default_factory=list)


class ApktoolCfg(_Strict):
    timeout_s: int = Timeout


class FlowDroidCfg(_Strict):
    timeout_s: int = Timeout
    dataflow_timeout_s: int = Timeout
    java_xmx: str = Field(pattern=r"^[0-9]+[mMgG]$")
    sources_sinks: str


class SemgrepCfg(_Strict):
    timeout_s: int = Timeout
    rules_dir: str


class AndroguardCfg(_Strict):
    timeout_s: int = Field(default=600, gt=0, description="seconds")


class ToolsCfg(_Strict):
    jadx: JadxCfg
    apktool: ApktoolCfg
    androguard: AndroguardCfg = Field(default_factory=AndroguardCfg)
    flowdroid: FlowDroidCfg
    semgrep: SemgrepCfg


class ReachabilityCfg(_Strict):
    enabled: bool
    max_path_depth: int = Field(ge=1)
    icc_tool: Literal["iccbot", "iccta", "androguard_fallback"]


class RagCfg(_Strict):
    enabled: bool
    embedding_model: str
    top_k: int = Field(ge=1)
    corpus_dir: str


class GroundingCfg(_Strict):
    slice_token_budget: int = Field(ge=1)
    caller_depth: int = Field(ge=0)
    rag: RagCfg
    # Ablation switches (configs/ablations.yaml). Defaults = the full system.
    use_taint_facts: bool = True
    whole_class: bool = False


class LlmCfg(_Strict):
    provider: Literal["openai_compatible", "hosted"]
    base_url: str | None = None
    model: str
    temperature: float = Field(ge=0)
    max_tokens: int = Field(ge=1)
    structured_output: bool
    retries_on_invalid_json: int = Field(ge=0)
    cache_dir: str
    prompt_variant: Literal["default", "no_sanitisation"] = "default"


SoftCheck = Literal["W_LINES_OUT_OF_RANGE", "W_STANDARD_UNCITED"]


class VerifyCfg(_Strict):
    enabled: bool
    soft_checks: list[SoftCheck]


class ReportCfg(_Strict):
    include_patch_suggestion: bool


class Config(_Strict):
    run: RunCfg
    tools: ToolsCfg
    classes: dict[str, list[str]]
    reachability: ReachabilityCfg
    grounding: GroundingCfg
    llm: LlmCfg
    verify: VerifyCfg
    report: ReportCfg

    def allowed_cwes(self, class_id: str) -> list[str]:
        return list(self.classes.get(class_id, []))


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Return ``base`` with ``override`` merged in recursively (override wins). Inputs are not mutated."""
    out = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigError(f"config not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top level must be a mapping")
    return data


def validate_config(data: dict[str, Any], source: str = "<dict>") -> Config:
    try:
        return Config.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"{source}: {exc}") from exc


def load_config(path: str | Path, overrides: dict[str, Any] | None = None) -> Config:
    """Load ``path``, apply optional ``overrides`` (deep merge), and validate strictly."""
    p = Path(path)
    data = _read_yaml(p)
    if overrides:
        data = deep_merge(data, overrides)
    return validate_config(data, str(p))


def load_ablations(path: str | Path) -> dict[str, Config]:
    """Resolve every ablation in an ablations file into a validated config, keyed by ablation name."""
    p = Path(path)
    spec = _read_yaml(p)
    unknown = set(spec) - {"base", "repeats", "ablations"}
    if unknown:
        raise ConfigError(f"{p}: unknown keys {sorted(unknown)}")
    base = Path(spec["base"])
    if not base.is_absolute() and not base.exists():
        base = p.parent.parent / base
    base_data = _read_yaml(base)
    return {
        name: validate_config(deep_merge(base_data, ov or {}), f"{p}:{name}")
        for name, ov in sorted(spec.get("ablations", {}).items())
    }
