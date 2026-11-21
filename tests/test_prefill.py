from __future__ import annotations

from pathlib import Path

import pytest

from egavd.config import load_config
from egavd.dataset.ingest import ApkRecord
from egavd.dataset.prefill import (
    ApkView,
    DexMethod,
    GheraMap,
    MapEntry,
    coverage_errors,
    ghera_benchmarks,
    load_ghera_map,
    prefill_ghera,
)
from egavd.store import validate

ROOT = Path(__file__).parents[1]
CLASSES = load_config(ROOT / "configs" / "default.yaml").classes
BENCH = "Crypto/ECB-Lean"
PKG = "edu/ksu/cs/benign"

VULN_SRC = """package edu.ksu.cs.benign;
public class Enc {
    byte[] enc(String s) { return Cipher.getInstance("AES").doFinal(s.getBytes()); }
    void unrelated() { }
}
"""
FIXED_SRC = """package edu.ksu.cs.benign;
public class Enc {
    byte[] enc(String s) { return Cipher.getInstance("AES/GCM/NoPadding").doFinal(s.getBytes()); }
}
"""


def _rec(variant: str, sha_ch: str, rel: str) -> ApkRecord:
    return ApkRecord(sha256=sha_ch * 64, source="ghera", app_name=Path(rel).stem, family=f"ghera/{BENCH}",
                     has_source=True, variant=variant, raw_path=f"ghera/{BENCH}/{rel}")  # type: ignore[arg-type]


def _tree(tmp_path: Path, secure_src: str | None = FIXED_SRC) -> Path:
    raw = tmp_path / "raw"
    b = raw / "ghera" / BENCH
    (b / "README.md").parent.mkdir(parents=True)
    (b / "README.md").write_text("# Summary\nApps that use ECB.\n\n# Next\n", encoding="utf-8")
    for variant, src in (("Benign", VULN_SRC), ("Secure", secure_src)):
        if src is None:
            continue
        d = b / variant / "app" / "src" / "main" / "java" / PKG
        d.mkdir(parents=True)
        (d / "Enc.java").write_text(src, encoding="utf-8")
        (b / variant / f"{variant.lower()}.apk").write_bytes(b"x")
    return raw


SIG = "<edu.ksu.cs.benign.Enc: byte[] enc(java.lang.String)>"
VIEW = ApkView([DexMethod("edu.ksu.cs.benign.Enc", "enc", SIG),
                DexMethod("edu.ksu.cs.benign.Enc", "unrelated", "<edu.ksu.cs.benign.Enc: void unrelated()>")],
               frozenset({"edu.ksu.cs.benign.Enc"}))
INDEX = [_rec("benign", "a", "Benign/benign.apk"), _rec("secure", "b", "Secure/secure.apk"),
         _rec("malicious", "c", "Malicious/m.apk")]


def _map(**kw: object) -> GheraMap:
    entry = {"class_id": "weak_crypto", "cwe": ["CWE-327"], "anchor": r"Cipher\.getInstance\(", **kw}
    return GheraMap(benchmarks={BENCH: MapEntry.model_validate(entry)})


def test_vulnerable_and_secure_labels(tmp_path: Path) -> None:
    raw = _tree(tmp_path)
    res = prefill_ghera(raw, INDEX, _map(), lambda a: VIEW)
    assert res.misses == []
    assert [(lab["label_id"], lab["is_vulnerable"], lab["method_signature"]) for lab in res.labels] == [
        ("L-aaaaaaaa-1", True, SIG), ("L-bbbbbbbb-1", False, SIG)]
    for lab in res.labels:
        validate(lab, "label")
        assert lab["confirmed"] is False and lab["labelled_by"] == "prefill"
    vuln, sec = res.review
    assert vuln["readme_summary"] == "Apps that use ECB." and 'getInstance("AES")' in vuln["snippet"]
    assert sec["variant"] == "secure (fixed)" and "GCM" in sec["snippet"]


def test_secure_falls_back_to_pointer_when_anchor_gone(tmp_path: Path) -> None:
    raw = _tree(tmp_path, secure_src=FIXED_SRC.replace("Cipher.getInstance", "Crypto.make"))
    sec = prefill_ghera(raw, INDEX, _map(), lambda a: VIEW).review[1]
    assert sec["source_ref"].startswith("fixed version of ghera/") and sec["snippet"] == ""


def test_secure_missing_method_is_reported(tmp_path: Path) -> None:
    raw = _tree(tmp_path)
    empty = ApkView([], frozenset())
    res = prefill_ghera(raw, INDEX, _map(), lambda a: VIEW if a.variant == "benign" else empty)
    assert len(res.labels) == 1 and res.misses == [f"{BENCH} [secure] secure: fixed location not found"]


def test_anchor_not_found_and_not_in_dex(tmp_path: Path) -> None:
    raw = _tree(tmp_path)
    res = prefill_ghera(raw, INDEX, _map(anchor="NoSuchCall"), lambda a: VIEW)
    assert res.labels == [] and any("anchor 'NoSuchCall' not found" in m for m in res.misses)
    res = prefill_ghera(raw, INDEX, _map(), lambda a: ApkView([], frozenset()))
    assert any("enc in edu.ksu.cs.benign.Enc not in dex" in m for m in res.misses)


def test_component_labels(tmp_path: Path) -> None:
    raw = _tree(tmp_path)
    m = _map(class_id="exported_component", cwe=["CWE-926"], anchor="class Enc")
    labs = prefill_ghera(raw, INDEX, m, lambda a: VIEW).labels
    want = [("edu.ksu.cs.benign.Enc", None)] * 2
    assert [(lab["component"], lab["method_signature"]) for lab in labs] == want
    lit = GheraMap(benchmarks={BENCH: MapEntry(class_id="exported_component", component="x.Y")})
    res = prefill_ghera(raw, INDEX, lit, lambda a: ApkView([], frozenset({"x.Y"})))
    assert [lab["component"] for lab in res.labels] == ["x.Y", "x.Y"]


def test_deterministic(tmp_path: Path) -> None:
    raw = _tree(tmp_path)
    assert prefill_ghera(raw, INDEX, _map(), lambda a: VIEW).labels == \
        prefill_ghera(raw, list(reversed(INDEX)), _map(), lambda a: VIEW).labels


def test_map_validation_and_coverage(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        MapEntry(class_id="sqli")  # neither anchor nor component
    p = tmp_path / "m.yaml"
    p.write_text("benchmarks:\n  A/B: {class_id: sqli, cwe: [CWE-327], anchor: x}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="not allowed"):
        load_ghera_map(p, CLASSES)
    raw = _tree(tmp_path)
    (raw / "ghera" / "Misc" / "Helper").mkdir(parents=True)
    (raw / "ghera" / "Misc" / "Helper" / "README.md").write_text("no apk", encoding="utf-8")
    assert ghera_benchmarks(raw) == [BENCH]
    gm = GheraMap(benchmarks={}, out_of_scope={"X/Y": "gone"})
    assert coverage_errors(gm, [BENCH]) == [f"benchmark not in map: {BENCH}",
                                            "map entry has no benchmark folder: X/Y"]


def test_repo_map_is_valid() -> None:
    gm = load_ghera_map(ROOT / "data" / "prefill" / "ghera_map.yaml", CLASSES)
    assert len(gm.benchmarks) + len(gm.out_of_scope) == 62


def test_overloads_resolved_by_parameter_types(tmp_path: Path) -> None:
    from egavd.dataset.javasrc import find_anchor
    from egavd.dataset.prefill import resolve_method

    src = """package p;
class C {
    boolean go(WebView w, String u) { return a(); }
    boolean go(WebView w, WebResourceRequest r) { return a(); }
}
"""
    s1 = "<p.C: boolean go(android.webkit.WebView,java.lang.String)>"
    s2 = "<p.C: boolean go(android.webkit.WebView,android.webkit.WebResourceRequest)>"
    view = ApkView([DexMethod("p.C", "go", s1), DexMethod("p.C", "go", s2)], frozenset())
    import re as _re

    hits = find_anchor(src, _re.compile(r"boolean go\("))
    assert [resolve_method(loc, view) for loc, _ in hits] == [[s1], [s2]]


def test_repo_insecurebank_map_is_valid() -> None:
    from egavd.dataset.prefill_insecurebank import load_insecurebank_map

    m = load_insecurebank_map(ROOT / "data" / "prefill" / "insecurebank_map.yaml", CLASSES)
    assert m.apk == "InsecureBankv2/InsecureBankv2.apk" and len(m.entries) >= 10
