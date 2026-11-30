import importlib.util
from pathlib import Path

import pytest

from egavd.config import load_config

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("demo_summary", ROOT / "scripts" / "demo_summary.py")
assert spec and spec.loader
ds = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ds)


def test_priority_formula():
    assert ds.priority([]) == 0
    assert ds.priority([("insecure_tls", "T2")]) == pytest.approx(70)
    assert ds.priority([("log_leak", "T2"), ("data_leak", "T3")]) == pytest.approx(100 * (1 - 0.65 * 0.76))


def test_every_class_has_a_severity():
    assert set(load_config(ROOT / "configs/default.yaml").classes) == set(ds.SEVERITY)


def test_accuracy_is_only_stated_when_measured():
    ours = {"predictions": 2, "P": 0.5, "R": 1.0, "F1": 0.667}
    card = {"labels": {"vulnerable": 1, "secure_twin": 0}, "systems": {"OURS": ours}}
    assert "F1 0.67" in ds.accuracy_text(card, False)
    assert "frozen" in ds.accuracy_text(card, True)
    assert "unknown" in ds.accuracy_text({**card, "labels": {"vulnerable": 0, "secure_twin": 0}}, False)
    assert "2 alarm" in ds.accuracy_text({**card, "labels": {"vulnerable": 0, "secure_twin": 1}}, False)
