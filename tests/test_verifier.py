"""M7: deliberately corrupted findings must each be rejected with the right reason code."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from egavd import store
from egavd.config import load_config
from egavd.verify.citation_verifier import ArtifactStore, verify

ROOT = Path(__file__).parents[1]
CLASSES = load_config(ROOT / "configs" / "default.yaml").classes
SHA = "3" * 64
NS = 'xmlns:android="http://schemas.android.com/apk/res/android"'
MANIFEST = (f'<manifest {NS} package="a"><application>'
            '<receiver android:name="a.R" android:exported="true"/></application></manifest>')
SRC = """package a;
public class R {
    void enc() {
        Cipher c = Cipher.getInstance("AES");
    }

    void other() {
        int secret = 42;
    }
}
"""
ENC = "<a.R: void enc()>"


def _store(tmp_path: Path) -> ArtifactStore:
    from egavd.store import RunPaths

    p = RunPaths(tmp_path).apk(SHA)
    (p.sources / "a").mkdir(parents=True)
    (p.sources / "a" / "R.java").write_text(SRC, encoding="utf-8")
    p.manifest_xml.write_text(MANIFEST, encoding="utf-8")
    meths = [{"signature": ENC, "class_name": "a.R", "file": "a/R.java", "start_line": 3, "end_line": 5,
              "body_sha256": None, "decompiled_ok": True, "is_lifecycle": False},
             {"signature": "<a.R: void other()>", "class_name": "a.R", "file": "a/R.java", "start_line": 7,
              "end_line": 9, "body_sha256": None, "decompiled_ok": True, "is_lifecycle": False}]
    store.write_jsonl(p.methods, meths, "method")
    store.write_json(p.callgraph, {"nodes": [ENC, "<javax.crypto.Cipher: javax.crypto.Cipher getInstance(java.lang.String)>"],
                                   "edges": []}, "callgraph")
    return ArtifactStore.load(p, CLASSES)


SLICE = {"candidate_id": "C-33333333-1", "class_id": "weak_crypto", "deterministic_tier": "T2", "token_estimate": 99,
         "evidence": [
             {"id": "E1", "type": "code", "method": ENC, "file": "a/R.java", "lines": [3, 5],
              "text": 'void enc() {\n    Cipher c = Cipher.getInstance("AES");\n}'},
             {"id": "E2", "type": "taint_step", "method": ENC, "text": "$r1 = staticinvoke getInstance(\"AES\")"},
             {"id": "E3", "type": "taint_step", "method": ENC, "text": "virtualinvoke $r1.init()"},
             {"id": "E4", "type": "manifest", "xml_path": "/manifest/application/receiver[1]",
              "attribute": "android:exported", "value": "true", "text": '<receiver android:name="a.R" android:exported="true"/>'},
             {"id": "E5", "type": "guard", "method": ENC, "text": "checkCallingPermission: x"},
             {"id": "E6", "type": "standard", "standard_ref": "CWE-327", "text": "CWE-327: Use of a Broken Crypto"},
         ]}
GOOD = {"candidate_id": "C-33333333-1", "verdict": "vulnerable", "cwe": "CWE-327", "masvs": "MASVS-CRYPTO-1",
        "confidence": 0.9, "evidence_ids": ["E1", "E4", "E6"],
        "quotes": [{"evidence_id": "E1", "text": 'Cipher.getInstance("AES");'},
                   {"evidence_id": "E4", "text": 'android:exported="true"'}],
        "taint_path": ["E2", "E3"],
        "reachability": {"tier": "T2", "agrees_with_deterministic": True, "downgrade_guard_id": None},
        "checks": {"sanitisation": "n/a", "permission_check": "none", "crypto_parameters": "AES default ECB"},
        "reasoning": f"{ENC} uses ECB.", "patch_suggestion": None}


def test_valid_finding_is_verified(tmp_path: Path) -> None:
    store.validate(GOOD, "finding")
    v = verify(GOOD, SLICE, _store(tmp_path))
    assert v["verified"] and v["hard_failed"] == [] and v["soft_failed"] == []


def _corrupt(fn):  # type: ignore[no-untyped-def]
    f, s = copy.deepcopy(GOOD), copy.deepcopy(SLICE)
    fn(f, s)
    return f, s


CASES = [
    ("fake evidence id", lambda f, s: f["evidence_ids"].append("E99"), "E_ID_UNKNOWN"),
    ("fake method in reasoning", lambda f, s: f.update(reasoning="<a.R: void ghost()> leaks it"), "E_METHOD_MISSING"),
    ("fake method in evidence", lambda f, s: s["evidence"][0].update(method="<a.R: void ghost()>"), "E_METHOD_MISSING"),
    ("quote not in evidence", lambda f, s: f["quotes"][0].update(text='Cipher.getInstance("DES");'), "E_QUOTE_MISMATCH"),
    ("wrong line: evidence text from another method",
     lambda f, s: (s["evidence"][0].update(text="int secret = 42;"), f["quotes"][0].update(text="int secret = 42;")),
     "E_QUOTE_MISMATCH"),
    ("wrong manifest attribute", lambda f, s: s["evidence"][3].update(value="false"), "E_MANIFEST_FALSE"),
    ("manifest element missing", lambda f, s: s["evidence"][3].update(xml_path="/manifest/application/service[1]"),
     "E_MANIFEST_FALSE"),
    ("taint order reversed", lambda f, s: f.update(taint_path=["E3", "E2"]), "E_TAINT_ORDER"),
    ("taint path cites a manifest item", lambda f, s: f.update(taint_path=["E2", "E4"]), "E_TAINT_ORDER"),
    ("tier raised", lambda f, s: f["reachability"].update(tier="T1", agrees_with_deterministic=False), "E_TIER_INCONSISTENT"),
    ("downgrade without guard", lambda f, s: f["reachability"].update(tier="T3", agrees_with_deterministic=False),
     "E_TIER_INCONSISTENT"),
    ("downgrade citing a non-guard", lambda f, s: f["reachability"].update(
        tier="T3", agrees_with_deterministic=False, downgrade_guard_id="E1"), "E_TIER_INCONSISTENT"),
    ("cwe not allowed", lambda f, s: f.update(cwe="CWE-89"), "E_CWE_INVALID"),
]


@pytest.mark.parametrize(("name", "fn", "code"), CASES, ids=[c[0] for c in CASES])
def test_corruptions_rejected(tmp_path: Path, name: str, fn, code: str) -> None:  # type: ignore[no-untyped-def]
    f, s = _corrupt(fn)
    v = verify(f, s, _store(tmp_path))
    assert not v["verified"] and code in v["hard_failed"], v


def test_guard_backed_downgrade_is_accepted(tmp_path: Path) -> None:
    f, s = _corrupt(lambda f, s: f["reachability"].update(tier="T3", agrees_with_deterministic=False,
                                                           downgrade_guard_id="E5"))
    assert verify(f, s, _store(tmp_path))["verified"]


def test_soft_checks_flag_but_keep(tmp_path: Path) -> None:
    f, s = _corrupt(lambda f, s: (f.update(evidence_ids=["E1"]), s["evidence"][0].update(lines=[1, 9])))
    v = verify(f, s, _store(tmp_path))
    assert v["verified"] and set(v["soft_failed"]) == {"W_STANDARD_UNCITED", "W_LINES_OUT_OF_RANGE"}


def test_run_verification_and_report(tmp_path: Path) -> None:
    from egavd.store import RunPaths
    from egavd.verify.citation_verifier import run_verification
    from egavd.verify.report import write_report

    _store(tmp_path)
    p = RunPaths(tmp_path).apk(SHA)
    store.write_jsonl(p.candidates, [
        {"candidate_id": "C-33333333-1", "apk_sha256": SHA, "class_id": "weak_crypto", "producer": "semgrep",
         "sink_method": ENC},
        {"candidate_id": "C-33333333-2", "apk_sha256": SHA, "class_id": "weak_crypto", "producer": "semgrep",
         "sink_method": ENC}], "candidate")
    store.write_json(p.slice("C-33333333-1"), SLICE, "slice")
    store.write_json(p.slice("C-33333333-2"), dict(SLICE, candidate_id="C-33333333-2"), "slice")
    good = dict(GOOD, patch_suggestion="Use AES/GCM with a random IV.")
    bad = dict(GOOD, candidate_id="C-33333333-2", evidence_ids=["E1", "E42"])
    for cid, f in (("C-33333333-1", good), ("C-33333333-2", bad)):
        store.write_json(p.judgement(cid), {"candidate_id": cid, "model": "m", "status": "ok", "raw_response": "{}",
                                            "parsed": f, "error": None, "cache_key": "k", "attempts": 1}, "judgement")
    assert run_verification(p, SHA, CLASSES, ("W_LINES_OUT_OF_RANGE", "W_STANDARD_UNCITED")) == \
        {"verified": 1, "rejected": 1}
    rej = store.read_jsonl(p.findings_rejected, "verified_finding")[0]
    assert rej["verification"]["hard_failed"] == ["E_ID_UNKNOWN"]
    # no_verifier ablation keeps everything
    assert run_verification(p, SHA, CLASSES, (), enabled=False) == {"verified": 2, "rejected": 0}
    run_verification(p, SHA, CLASSES, ())
    counts = write_report(p, SHA)
    assert counts == {"verified_vulnerable": 1, "verified_total": 1, "rejected_by_verifier": 1}
    page = p.report_html.read_text(encoding="utf-8")
    assert "T2: Needs another app" in page and "Unverified suggestion" in page and 'Cipher.getInstance(&quot;AES&quot;)' in page
