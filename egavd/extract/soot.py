"""Dalvik descriptors -> Soot-style signatures (the format FlowDroid and our labels use)."""

from __future__ import annotations

import re

_PRIMS = {"V": "void", "Z": "boolean", "B": "byte", "S": "short", "C": "char", "I": "int", "J": "long",
          "F": "float", "D": "double"}
_TYPE = re.compile(r"\[*(?:[VZBSCIJFD]|L[^;]+;)")


def dalvik_type_to_java(t: str) -> str:
    """``[Ljava/lang/String;`` -> ``java.lang.String[]``; ``I`` -> ``int``."""
    dims = len(t) - len(t.lstrip("["))
    base = t[dims:]
    if base.startswith("L") and base.endswith(";"):
        name = base[1:-1].replace("/", ".")
    elif base in _PRIMS:
        name = _PRIMS[base]
    else:
        raise ValueError(f"bad dalvik type: {t!r}")
    return name + "[]" * dims


def split_descriptor(desc: str) -> tuple[list[str], str]:
    """``(Ljava/lang/String;[BI)[B`` -> (['java.lang.String', 'byte[]', 'int'], 'byte[]')."""
    desc = desc.replace(" ", "")  # androguard may space-separate parameters
    m = re.fullmatch(r"\((.*)\)(.+)", desc)
    if not m:
        raise ValueError(f"bad method descriptor: {desc!r}")
    params_raw, ret = m.groups()
    params = _TYPE.findall(params_raw)
    if "".join(params) != params_raw or not _TYPE.fullmatch(ret):
        raise ValueError(f"bad method descriptor: {desc!r}")
    return [dalvik_type_to_java(p) for p in params], dalvik_type_to_java(ret)


def class_name_from_dalvik(cls: str) -> str:
    """``Lcom/ex/A$1;`` -> ``com.ex.A$1``."""
    return dalvik_type_to_java(cls)


def soot_signature(cls: str, name: str, desc: str) -> str:
    """Build ``<com.ex.A: byte[] enc(java.lang.String,int)>`` from a Dalvik class, name and descriptor."""
    params, ret = split_descriptor(desc)
    return f"<{class_name_from_dalvik(cls)}: {ret} {name}({','.join(params)})>"
