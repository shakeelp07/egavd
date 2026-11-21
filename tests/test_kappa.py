import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("kappa", Path(__file__).parents[1] / "scripts" / "kappa.py")
kappa_mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
spec.loader.exec_module(kappa_mod)  # type: ignore[union-attr]


def test_kappa_perfect_and_chance() -> None:
    assert kappa_mod.kappa(["tp", "fp", "tp"], ["tp", "fp", "tp"]) == 1.0
    assert round(kappa_mod.kappa(["tp", "tp", "fp", "fp"], ["tp", "fp", "tp", "fp"]), 3) == 0.0
