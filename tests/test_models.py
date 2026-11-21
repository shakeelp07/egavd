"""Each pydantic model in egavd/models.py must be structurally equivalent to its file in schemas/."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from egavd import models

SCHEMAS = Path(__file__).parents[1] / "schemas"
COMPARED = ("pattern", "minimum", "maximum", "minLength", "maxLength", "minItems", "maxItems")


def _resolve(node: dict[str, Any], defs: dict[str, Any]) -> dict[str, Any]:
    while "$ref" in node:
        node = {**defs[node["$ref"].split("/")[-1]], **{k: v for k, v in node.items() if k != "$ref"}}
    return node


def normalise(node: dict[str, Any], defs: dict[str, Any]) -> dict[str, Any]:
    """Reduce a JSON Schema node to the facts both sides must agree on."""
    node = _resolve(node, defs)
    branches = [_resolve(b, defs) for b in node.get("anyOf", [])] or [node]
    types: set[str] = set()
    enum: set[Any] | None = None
    merged: dict[str, Any] = {}
    for b in branches:
        t = b.get("type")
        types |= set(t) if isinstance(t, list) else ({t} if t else set())
        values = b.get("enum", [b["const"]] if "const" in b else None)
        if values is not None:
            enum = (enum or set()) | set(values)
        for k, v in b.items():
            if k not in ("type", "anyOf", "enum", "const"):
                merged.setdefault(k, v)
    if enum is not None and "null" in types:
        enum.add(None)
    out: dict[str, Any] = {"type": sorted(types), "enum": None if enum is None else sorted(enum, key=str)}
    out.update({k: merged[k] for k in COMPARED if k in merged})
    if "object" in types:
        out["additionalProperties"] = merged.get("additionalProperties", True) is not False
        props = merged.get("properties", {})
        out["required"] = sorted(merged.get("required", []))
        out["properties"] = {k: normalise(v, defs) for k, v in props.items()}
    if "array" in types and "items" in merged:
        out["items"] = normalise(merged["items"], defs)
    return out


def _diff(a: Any, b: Any, path: str = "") -> list[str]:
    if isinstance(a, dict) and isinstance(b, dict):
        out = []
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                out.append(f"{path}/{k}: only in {'model' if k in a else 'schema'}")
            else:
                out += _diff(a[k], b[k], f"{path}/{k}")
        return out
    return [] if a == b else [f"{path}: model={a!r} schema={b!r}"]


@pytest.mark.parametrize("model", models.ALL_RECORDS, ids=lambda m: m.__name__)
def test_model_matches_schema(model: type[models.Record]) -> None:
    schema = json.loads((SCHEMAS / f"{model.SCHEMA}.schema.json").read_text(encoding="utf-8"))
    generated = model.model_json_schema(by_alias=True)
    got = normalise(generated, generated.get("$defs", {}))
    want = normalise(schema, schema.get("$defs", {}))
    assert _diff(got, want) == []


def test_every_schema_has_a_model() -> None:
    names = {p.name.removesuffix(".schema.json") for p in SCHEMAS.glob("*.schema.json")}
    assert names == {m.SCHEMA for m in models.ALL_RECORDS}


def test_minimal_records_round_trip() -> None:
    from egavd.store import validate

    sha = "a" * 64
    samples: list[models.Record] = [
        models.Candidate(candidate_id="C-0a1b2c3d-1", apk_sha256=sha, class_id="sqli",
                         producer="semgrep", sink_method=None),
        models.Label(label_id="L-0a1b2c3d-1", apk_sha256=sha, source="ghera", is_vulnerable=True,
                     class_id="sqli"),
        models.Method(signature="<a.B: void c()>", class_name="a.B", decompiled_ok=True),
        models.Reachability(candidate_id="C-0a1b2c3d-1", tier="T2", entry_points=[], guards=[],
                            path=[models.PathEdge(**{"from": "a", "to": "b", "edge": "call"})]),
        models.Slice(candidate_id="C-0a1b2c3d-1", class_id="sqli", deterministic_tier="T3",
                     token_estimate=10, evidence=[models.Evidence(id="E1", type="code", text="x")]),
    ]
    for rec in samples:
        data = validate(rec.to_record(), rec.SCHEMA)
        assert type(rec).model_validate(data) == rec


def test_path_edge_dumps_from_alias() -> None:
    edge = models.PathEdge(**{"from": "a", "to": "b", "edge": "call"})
    assert edge.model_dump(by_alias=True)["from"] == "a"
