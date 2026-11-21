"""Every contract in schemas/ must be a valid JSON Schema (draft 2020-12)."""

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

SCHEMAS = sorted((Path(__file__).parents[1] / "schemas").glob("*.schema.json"))


@pytest.mark.parametrize("path", SCHEMAS, ids=lambda p: p.name)
def test_schema_is_valid(path: Path) -> None:
    Draft202012Validator.check_schema(json.loads(path.read_text()))


def test_example_finding_validates() -> None:
    schema = json.loads((SCHEMAS[0].parent / "finding.schema.json").read_text())
    finding = {
        "candidate_id": "C-0a1b2c3d-1",
        "verdict": "vulnerable",
        "cwe": "CWE-89",
        "masvs": "MASVS-CODE",
        "confidence": 0.8,
        "evidence_ids": ["E1", "E2"],
        "quotes": [{"evidence_id": "E2", "text": "db.rawQuery(q, null)"}],
        "taint_path": ["E1", "E2"],
        "reachability": {"tier": "T2", "agrees_with_deterministic": True, "downgrade_guard_id": None},
        "checks": {"sanitisation": "none on path", "permission_check": "none", "crypto_parameters": "n/a"},
        "reasoning": "Intent extra concatenated into SQL.",
        "patch_suggestion": None,
    }
    Draft202012Validator(schema).validate(finding)
