import re
from pathlib import Path

from egavd.dataset.javasrc import ANON, blank_comments_and_literals, find_anchor

SRC = (Path(__file__).parent / "fixtures" / "java" / "Sample.java").read_text(encoding="utf-8")


def _hits(pattern: str) -> list[tuple[tuple[str, ...], str | None, int]]:
    return [(loc.class_path, loc.method, loc.line) for loc, _ in find_anchor(SRC, re.compile(pattern))]


def test_blanking_keeps_offsets() -> None:
    out = blank_comments_and_literals(SRC)
    assert len(out) == len(SRC) and out.count("\n") == SRC.count("\n")
    assert "Cipher.getInstance(\"DES\")" not in out and "{not a brace}" not in out
    kept = blank_comments_and_literals(SRC, literals=False)
    assert '"AES/ECB/PKCS5Padding"' in kept and "DES" not in kept


def test_methods_anonymous_and_lambda() -> None:
    assert _hits(r"Cipher\.getInstance\(") == [
        (("Sample",), "onCreate", 17),
        (("Sample", ANON + "1"), "onClick", 22),
        (("Sample",), "onCreate", 29),  # lambda body is attributed to the enclosing method
    ]


def test_literal_matches_and_comment_skipped() -> None:
    assert _hits(r"AES/ECB") == [(("Sample",), "onCreate", 17)]
    assert _hits(r'"DES"') == []


def test_constructor_and_package() -> None:
    (loc, line), = find_anchor(SRC, re.compile(r'init\("AES"\)'))
    assert loc.method == "<init>" and loc.top_class == "edu.ksu.cs.benign.Sample"
    assert line == 'init("AES");'


def test_nested_class_and_braces_in_literals() -> None:
    assert _hits(r"\.execSQL\(") == [(("Sample", "Receiver"), "onReceive", 38)]


def test_declaration_anchor_resolves_into_body() -> None:
    assert _hits(r"extends BroadcastReceiver") == [(("Sample", "Receiver"), None, 33)]
    assert _hits(r"void onClick\(") == [(("Sample", ANON + "1"), "onClick", 21)]


def test_parse_params_and_spans() -> None:
    from egavd.dataset.javasrc import parse_params, simple_type

    assert parse_params("void f(final java.util.Map<String, List<Integer>> m, int[] a, String... s)") == (
        "Map", "int[]", "String[]")
    assert parse_params("void f()") == ()
    assert simple_type("Outer.Inner") == "Inner" and simple_type("a.B$C[]") == "C[]"
    (loc, _), = find_anchor(SRC, re.compile(r"\.execSQL\("))
    assert loc.params == ("Context", "Intent") and loc.span == (34, 40)


def test_static_initializer_is_clinit() -> None:
    src = "package p;\nclass A {\n    static String s;\n    static {\n        s = leak();\n    }\n}\n"
    (loc, _), = find_anchor(src, re.compile(r"leak\(\)"))
    assert loc.method == "<clinit>" and loc.params == ()


def test_anonymous_classes_numbered_like_javac() -> None:
    src = """package p;
class A {
    void f() {
        x(new Runnable() { public void run() { a1(); } });
        y(new Runnable() { public void run() { new Thread() { public void run() { a3(); } }; } });
    }
    class B { void g() { z(new Runnable() { public void run() { b1(); } }); } }
}
"""
    got = {line.strip()[:3]: loc.class_path for loc, line in find_anchor(src, re.compile(r"\b[ab][13]\("))}
    assert got == {"x(n": ("A", ANON + "1"), "y(n": ("A", ANON + "2", ANON + "1"),
                   "cla": ("A", "B", ANON + "1")}
