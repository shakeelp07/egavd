import pytest

from egavd.extract.soot import dalvik_type_to_java, soot_signature, split_descriptor


def test_types() -> None:
    assert dalvik_type_to_java("I") == "int"
    assert dalvik_type_to_java("[[B") == "byte[][]"
    assert dalvik_type_to_java("Ljava/lang/String;") == "java.lang.String"
    assert dalvik_type_to_java("[Landroid/content/Intent;") == "android.content.Intent[]"


def test_descriptor() -> None:
    assert split_descriptor("(Ljava/lang/String;[BI)[B") == (["java.lang.String", "byte[]", "int"], "byte[]")
    assert split_descriptor("()V") == ([], "void")
    assert split_descriptor("(Ljava/lang/String; [B I)V") == (["java.lang.String", "byte[]", "int"], "void")


def test_soot_signature() -> None:
    assert soot_signature("Lcom/ex/A$1;", "onClick", "(Landroid/view/View;)V") == \
        "<com.ex.A$1: void onClick(android.view.View)>"
    assert soot_signature("La/B;", "<init>", "(IJ)V") == "<a.B: void <init>(int,long)>"


@pytest.mark.parametrize("bad", ["V", "(X)V", "(Ljava/lang/String)V", "()"])
def test_bad_descriptors(bad: str) -> None:
    with pytest.raises(ValueError):
        split_descriptor(bad)
