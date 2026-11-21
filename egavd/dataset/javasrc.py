"""A small, dependency-free Java scope scanner for locating the method around a source line.

It is good enough for benchmark sources (Ghera, DroidBench): it tracks package, named and anonymous
classes and method bodies by brace matching after blanking comments and literals. It does not attempt
generics-heavy or Java 8+ edge cases; lambdas are treated as plain blocks (attributed to the enclosing
method).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

ANON = "$anon"
_KEYWORDS = frozenset({"if", "for", "while", "switch", "catch", "synchronized", "try", "else", "do", "return",
                       "new", "finally", "throw", "case", "assert"})
_ANON_RE = re.compile(r"\bnew\s+[\w.]+(?:\s*<[^{}()]*>)?\s*\([^{};]*\)\s*$", re.S)
_CLASS_RE = re.compile(r"\b(?:class|interface|enum)\s+(\w+)")
_METHOD_RE = re.compile(r"(\w+)\s*\((?:[^()]|\([^()]*\))*\)\s*(?:throws\s+[\w.,\s]+)?$", re.S)
_PACKAGE_RE = re.compile(r"^\s*package\s+([\w.]+)\s*;", re.M)


def blank_comments_and_literals(src: str, *, literals: bool = True) -> str:
    """Replace comments (and, if ``literals``, string/char literal contents) with spaces.

    Offsets and newlines are preserved.
    """
    out = list(src)
    i, n = 0, len(src)

    def blank(a: int, b: int) -> None:
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank(i, j)
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            if literals:
                blank(i + 1, min(j, n))
            i = j + 1
        else:
            i += 1
    return "".join(out)


@dataclass(frozen=True)
class Scope:
    kind: str  # class | anon | method | block
    name: str
    start: int
    end: int  # offset of the closing brace (or len(src) if unbalanced)


@dataclass(frozen=True)
class Location:
    package: str
    class_path: tuple[str, ...]  # named classes and ANON markers, outermost first
    method: str | None  # None when the offset is not inside a method body
    line: int

    @property
    def top_class(self) -> str:
        return f"{self.package}.{self.class_path[0]}" if self.package else self.class_path[0]


def scan_scopes(src: str) -> list[Scope]:
    code = blank_comments_and_literals(src)
    scopes: list[Scope] = []
    stack: list[tuple[str, str, int]] = []
    last = 0  # offset just after the last ; { or }
    for i, c in enumerate(code):
        if c == "{":
            header = code[last:i].strip()
            if header.endswith("->"):
                kind, name = "block", ""
            elif _ANON_RE.search(header):
                kind, name = "anon", ANON
            elif m := _CLASS_RE.search(header):
                kind, name = "class", m.group(1)
            elif (m := _METHOD_RE.search(header)) and m.group(1) not in _KEYWORDS and not re.search(
                    r"\bnew\s+$", header[:m.start()]):
                kind, name = "method", m.group(1)
            else:
                kind, name = "block", ""
            stack.append((kind, name, i))
            last = i + 1
        elif c == "}":
            if stack:
                kind, name, start = stack.pop()
                scopes.append(Scope(kind, name, start, i))
            last = i + 1
        elif c == ";":
            last = i + 1
    scopes.extend(Scope(kind, name, start, len(code)) for kind, name, start in stack)
    return sorted(scopes, key=lambda s: s.start)


def locate(src: str, offset: int, scopes: list[Scope] | None = None) -> Location | None:
    """Package, enclosing class path and innermost method at ``offset``. None if outside any class."""
    scopes = scan_scopes(src) if scopes is None else scopes
    enclosing = sorted((s for s in scopes if s.start < offset <= s.end), key=lambda s: s.start)
    classes = [s for s in enclosing if s.kind in ("class", "anon")]
    if not classes or classes[0].kind != "class":
        return None
    methods = [s for s in enclosing if s.kind == "method"]
    method = None
    path_end = len(enclosing)
    if methods:
        inner = methods[-1]
        method = inner.name
        path_end = enclosing.index(inner)
    class_path = tuple(s.name for s in enclosing[:path_end] if s.kind in ("class", "anon"))
    if method is not None and class_path and method == class_path[-1]:
        method = "<init>"
    pkg = _PACKAGE_RE.search(blank_comments_and_literals(src))
    return Location(pkg.group(1) if pkg else "", class_path, method, src.count("\n", 0, offset) + 1)


def find_anchor(src: str, pattern: re.Pattern[str]) -> list[tuple[Location, str]]:
    """Every match of ``pattern`` outside comments, with its location and source line.

    Matching runs on the raw source, so string literals count. A match inside a declaration header
    (``class X extends Y``, ``void verify(...)``) is located inside the body that header opens.
    """
    scopes = scan_scopes(src)
    code = blank_comments_and_literals(src)
    no_comments = blank_comments_and_literals(src, literals=False)
    out: list[tuple[Location, str]] = []
    for m in pattern.finditer(src):
        if not no_comments[m.start():m.end()].strip():
            continue  # inside a comment
        offset = m.start()
        nxt = re.search(r"[;{}]", code[m.end():])
        if nxt and nxt.group() == "{":
            offset = m.end() + nxt.start() + 1
        loc = locate(src, offset, scopes)
        if loc is None:
            continue
        line_start = src.rfind("\n", 0, m.start()) + 1
        line_end = src.find("\n", m.start())
        out.append((loc, src[line_start:line_end if line_end >= 0 else len(src)].strip()))
    return out
