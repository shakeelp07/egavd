from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from egavd.config import ConfigError, deep_merge, load_ablations, load_config

ROOT = Path(__file__).parents[1]
DEFAULT = ROOT / "configs" / "default.yaml"


def test_default_config_loads() -> None:
    cfg = load_config(DEFAULT)
    assert cfg.tools.flowdroid.java_xmx == "8g"
    assert cfg.allowed_cwes("sqli") == ["CWE-89"]
    assert cfg.grounding.use_taint_facts is True


def _write(tmp_path: Path, data: dict) -> Path:
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump(data), encoding="utf-8")
    return p


def _default() -> dict:
    return yaml.safe_load(DEFAULT.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "override",
    [{"bogus": 1}, {"llm": {"temprature": 0}}, {"grounding": {"rag": {"extra": True}}}],
    ids=["top", "typo", "nested"],
)
def test_unknown_keys_fail(tmp_path: Path, override: dict) -> None:
    with pytest.raises(ConfigError):
        load_config(_write(tmp_path, deep_merge(_default(), override)))


def test_bad_value_fails(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_config(_write(tmp_path, deep_merge(_default(), {"tools": {"jadx": {"timeout_s": 0}}})))


def test_missing_section_fails(tmp_path: Path) -> None:
    data = _default()
    del data["verify"]
    with pytest.raises(ConfigError):
        load_config(_write(tmp_path, data))


def test_missing_file_and_bad_yaml(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_config(tmp_path / "nope.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("a: [", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(bad)


def test_overrides_and_deep_merge_do_not_mutate() -> None:
    base = {"a": {"b": 1, "c": 2}}
    merged = deep_merge(base, {"a": {"b": 3}})
    assert merged == {"a": {"b": 3, "c": 2}} and base == {"a": {"b": 1, "c": 2}}
    cfg = load_config(DEFAULT, {"verify": {"enabled": False}})
    assert cfg.verify.enabled is False


def test_every_ablation_resolves() -> None:
    abl = load_ablations(ROOT / "configs" / "ablations.yaml")
    assert "full" in abl and abl["no_rag"].grounding.rag.enabled is False
    assert abl["no_sanitisation_prompt"].llm.prompt_variant == "no_sanitisation"
