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
        (("Sample", ANON), "onClick", 22),
        (("Sample",), "onCreate", 26),  # lambda body is attributed to the enclosing method
    ]


def test_literal_matches_and_comment_skipped() -> None:
    assert _hits(r"AES/ECB") == [(("Sample",), "onCreate", 17)]
    assert _hits(r'"DES"') == []


def test_constructor_and_package() -> None:
    (loc, line), = find_anchor(SRC, re.compile(r'init\("AES"\)'))
    assert loc.method == "<init>" and loc.top_class == "edu.ksu.cs.benign.Sample"
    assert line == 'init("AES");'


def test_nested_class_and_braces_in_literals() -> None:
    assert _hits(r"\.execSQL\(") == [(("Sample", "Receiver"), "onReceive", 35)]


def test_declaration_anchor_resolves_into_body() -> None:
    assert _hits(r"extends BroadcastReceiver") == [(("Sample", "Receiver"), None, 30)]
    assert _hits(r"void onClick\(") == [(("Sample", ANON), "onClick", 21)]
