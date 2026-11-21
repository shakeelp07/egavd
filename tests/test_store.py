from __future__ import annotations

import json
from pathlib import Path

import pytest

from egavd import models, store
from egavd.config import load_config

SHA = "0123456789abcdef" * 4


def _cand(n: int = 1, **kw: object) -> dict:
    return {"candidate_id": f"C-0a1b2c3d-{n}", "apk_sha256": SHA, "class_id": "sqli",
            "producer": "flowdroid", "sink_method": "<a.B: void c()>", **kw}


def test_write_and_read_json_validates(tmp_path: Path) -> None:
    p = tmp_path / "x" / "c.json"
    store.write_json(p, _cand(), "candidate")
    assert store.read_json(p, "candidate")["class_id"] == "sqli"
    text = p.read_bytes()
    assert text.endswith(b"\n") and b"\r\n" not in text


def test_write_rejects_invalid_and_leaves_no_file(tmp_path: Path) -> None:
    p = tmp_path / "c.json"
    with pytest.raises(store.SchemaValidationError) as exc:
        store.write_json(p, _cand(producer="llm"), "candidate")
    assert "/producer" in str(exc.value)
    assert not p.exists() and list(tmp_path.iterdir()) == []


def test_unknown_field_rejected(tmp_path: Path) -> None:
    with pytest.raises(store.SchemaValidationError):
        store.write_json(tmp_path / "c.json", _cand(extra=1), "candidate")


def test_read_rejects_invalid_file(tmp_path: Path) -> None:
    p = tmp_path / "c.json"
    p.write_text(json.dumps(_cand(apk_sha256="nothex")), encoding="utf-8")
    with pytest.raises(store.SchemaValidationError):
        store.read_json(p, "candidate")


def test_jsonl_append_read_and_line_numbers(tmp_path: Path) -> None:
    p = tmp_path / "c.jsonl"
    store.append_jsonl(p, _cand(1), "candidate")
    store.append_jsonl(p, models.Candidate.model_validate(_cand(2)), "candidate")
    assert [r["candidate_id"] for r in store.read_jsonl(p, "candidate")] == ["C-0a1b2c3d-1", "C-0a1b2c3d-2"]
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(_cand(3, producer="x")) + "\n")
    with pytest.raises(store.SchemaValidationError, match="line 3"):
        store.read_jsonl(p, "candidate")


def test_write_jsonl_is_deterministic(tmp_path: Path) -> None:
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    recs = [_cand(1), _cand(2)]
    store.write_jsonl(a, recs, "candidate")
    store.write_jsonl(b, [dict(reversed(list(r.items()))) for r in recs], "candidate")
    assert a.read_bytes() == b.read_bytes()


def test_unknown_schema(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        store.write_json(tmp_path / "x.json", {}, "nope")


def test_run_paths_layout(tmp_path: Path) -> None:
    run = store.RunPaths(tmp_path)
    apk = run.apk(SHA)
    assert apk.methods == tmp_path / SHA / "artifacts" / "methods.jsonl"
    assert apk.slice("C-0a1b2c3d-1").name == "C-0a1b2c3d-1.json"
    with pytest.raises(ValueError):
        run.apk("ABC")


def test_tools_lock_parsing(tmp_path: Path) -> None:
    lock = tmp_path / "tools.lock"
    lock.write_text("# c\njadx 1.5.6 abc https://x\nsemgrep 1.0 -  pip\n", encoding="utf-8")
    t = store.read_tools_lock(lock)
    assert t["jadx"] == {"version": "1.5.6", "sha256": "abc", "source": "https://x"}
    assert t["semgrep"]["source"] == "pip"
    assert "jadx" in store.read_tools_lock()  # the real lock file parses


def test_write_run_json(tmp_path: Path) -> None:
    cfg = load_config(Path(__file__).parents[1] / "configs" / "default.yaml")
    run = store.RunPaths(tmp_path)
    store.write_run_json(run, cfg, started_at=store.utc_now())
    data = json.loads(run.run_json.read_text(encoding="utf-8"))
    assert data["model_id"] == cfg.llm.model and data["config"]["run"]["seed"] == 13
    assert set(data) >= {"git_commit", "tools", "started_at", "ended_at"}
