"""Map Soot signatures to JADX ``file`` + ``start_line..end_line`` (M2). Rules in docs/DECISIONS.md."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from egavd.dataset.javasrc import ANON, Scope, scan_scopes, simple_type

_PACKAGE = re.compile(r"^\s*package\s+([\w.]+)\s*;", re.M)
_FROM_CLASS = re.compile(r"//\s*from class:\s*([\w.$]+)")
_SOOT = re.compile(r"^<([^:]+):\s+(\S+)\s+([^(]+)\((.*)\)>$")


@dataclass(frozen=True)
class MethodLoc:
    file: str  # relative to artifacts/sources/, POSIX
    start_line: int
    end_line: int


Key = tuple[str, str, tuple[str, ...]]  # (class name with $, method name, simple param types)
CLASS_SPAN = "<class>"  # pseudo method name: the class body's own span


def parse_soot(sig: str) -> tuple[str, str, tuple[str, ...]]:
    """``<a.B$1: void f(int,java.lang.String)>`` -> ('a.B$1', 'f', ('int', 'String'))."""
    m = _SOOT.match(sig.strip())
    if not m:
        raise ValueError(f"not a Soot signature: {sig!r}")
    cls, _ret, name, params = m.groups()
    return cls, name.strip(), tuple(simple_type(p) for p in params.split(",")) if params.strip() else ()


def index_source(rel: str, src: str) -> dict[Key, MethodLoc]:
    """Every method in one JADX file, keyed by (class, name, simple param types)."""
    scopes = scan_scopes(src)
    lines = src.split("\n")
    pkg_m = _PACKAGE.search(src)
    pkg = pkg_m.group(1) if pkg_m else ""

    def line_of(offset: int) -> int:
        return src.count("\n", 0, offset) + 1

    class_name: dict[int, str] = {}  # scope start -> dotted class name with $ for nesting
    out: dict[Key, MethodLoc] = {}
    stack: list[Scope] = []
    for sc in scopes:
        while stack and stack[-1].end < sc.start:
            stack.pop()
        owner = next((s for s in reversed(stack) if s.kind in ("class", "anon")), None)
        if sc.kind == "class":
            class_name[sc.start] = (f"{class_name[owner.start]}${sc.name}" if owner is not None
                                    else (f"{pkg}.{sc.name}" if pkg else sc.name))
            out.setdefault((class_name[sc.start], CLASS_SPAN, ()),
                           MethodLoc(rel, line_of(sc.header_start), line_of(sc.end)))
        elif sc.kind == "anon" and owner is not None:
            m = _FROM_CLASS.search(lines[line_of(sc.start) - 1])
            suffix = m.group(1).rsplit(".", 1)[-1].rsplit("$", 1)[-1] if m else sc.name[len(ANON):]
            class_name[sc.start] = f"{class_name[owner.start]}${suffix}"
            out.setdefault((class_name[sc.start], CLASS_SPAN, ()),
                           MethodLoc(rel, line_of(sc.start), line_of(sc.end)))
        elif sc.kind == "method" and owner is not None and owner.start in class_name:
            cls = class_name[owner.start]
            simple = re.split(r"[.$]", cls)[-1]
            name = "<init>" if sc.name == simple else sc.name
            out.setdefault((cls, name, sc.params), MethodLoc(rel, line_of(sc.header_start), line_of(sc.end)))
        stack.append(sc)
    return out


class SigMap:
    """Index of all JADX sources under ``sources_dir``; ``lookup`` maps a Soot signature to its location."""

    def __init__(self, entries: dict[Key, MethodLoc]):
        self.entries = entries
        self._by_name: dict[tuple[str, str], list[MethodLoc]] = {}
        for (cls, name, _params), loc in entries.items():
            self._by_name.setdefault((cls, name), []).append(loc)

    @classmethod
    def from_sources(cls, sources_dir: Path) -> SigMap:
        entries: dict[Key, MethodLoc] = {}
        for f in sorted(sources_dir.rglob("*.java"), key=lambda p: p.as_posix()):
            rel = f.relative_to(sources_dir).as_posix()
            for k, v in index_source(rel, f.read_text(encoding="utf-8", errors="replace")).items():
                entries.setdefault(k, v)
        return cls(entries)

    @classmethod
    def from_texts(cls, files: Iterable[tuple[str, str]]) -> SigMap:
        entries: dict[Key, MethodLoc] = {}
        for rel, text in files:
            for k, v in index_source(rel, text).items():
                entries.setdefault(k, v)
        return cls(entries)

    def lookup(self, sig: str) -> MethodLoc | None:
        try:
            cls, name, params = parse_soot(sig)
        except ValueError:
            return None
        hit = self.entries.get((cls, name, params))
        if hit is not None:
            return hit
        same_name = self._by_name.get((cls, name), [])
        if len(same_name) == 1:
            return same_name[0]  # e.g. generics erased differently
        if not same_name and name in ("<init>", "<clinit>"):
            return self.entries.get((cls, CLASS_SPAN, ()))  # implicit: field initializers live in the class
        return None
