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
    start: int  # offset of the opening brace
    end: int  # offset of the closing brace (or len(src) if unbalanced)
    header_start: int = 0  # offset where the declaration header begins
    params: tuple[str, ...] = ()  # simple parameter type names, for methods


@dataclass(frozen=True)
class Location:
    package: str
    class_path: tuple[str, ...]  # named classes and ``$anonN`` markers, outermost first
    method: str | None  # None when the offset is not inside a method body
    line: int
    params: tuple[str, ...] | None = None  # simple parameter types of ``method``
    span: tuple[int, int] = (0, 0)  # first/last line of the innermost method (or class) declaration

    @property
    def top_class(self) -> str:
        return f"{self.package}.{self.class_path[0]}" if self.package else self.class_path[0]


def _split_top(text: str, sep: str = ",") -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in text:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth -= 1
        if ch == sep and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        parts.append("".join(cur))
    return parts


def simple_type(t: str) -> str:
    """``java.util.List<String>`` -> ``List``; ``a.Outer.Inner[]`` -> ``Inner[]``; ``T...`` -> ``T[]``."""
    t = re.sub(r"@\w+(?:\([^()]*\))?", "", t)
    while re.search(r"<[^<>]*>", t):
        t = re.sub(r"<[^<>]*>", "", t)
    t = t.replace("...", "[]").replace(" ", "")
    dims = t.count("[]")
    base = t.replace("[]", "")
    return re.split(r"[.$]", base)[-1] + "[]" * dims


def parse_params(header: str) -> tuple[str, ...]:
    """Simple parameter type names from a method header such as ``void f(final List<A> a, int[] b)``."""
    m = re.search(r"\((.*)\)", header, re.S)
    if not m or not m.group(1).strip():
        return ()
    out = []
    for p in _split_top(m.group(1)):
        p = re.sub(r"@\w+(?:\([^()]*\))?|\bfinal\b", " ", p).strip()
        p = re.sub(r"\s*\.\.\.\s*", "... ", p)
        typ = p.rsplit(None, 1)[0] if len(p.split()) > 1 else p
        out.append(simple_type(typ))
    return tuple(out)


def _is_anon_header(header: str) -> bool:
    """True if the header ends in ``new T(...)`` with balanced parentheses, checked from the last ``new``.

    ``new Thread(new Runnable() {`` -> the body belongs to ``new Runnable()``; ``try (X x = new X(f)) {``
    ends in an unbalanced ``new X(f))`` and is a plain block.
    """
    for m in reversed(list(re.finditer(r"\bnew\s", header))):
        tail = header[m.start():]
        if _ANON_RE.fullmatch(tail.strip()) or _ANON_RE.match(tail):
            return tail.count("(") == tail.count(")")
    return False


def scan_scopes(src: str) -> list[Scope]:
    code = blank_comments_and_literals(src)
    scopes: list[Scope] = []
    stack: list[tuple[str, str, int, int, tuple[str, ...]]] = []
    last = 0  # offset just after the last ; { or }
    for i, c in enumerate(code):
        if c == "{":
            raw = code[last:i]
            header = raw.strip()
            hstart = last + len(raw) - len(raw.lstrip())
            params: tuple[str, ...] = ()
            if header.endswith("->"):
                kind, name = "block", ""
            elif header == "static":
                kind, name = "method", "<clinit>"  # static initializer
            elif _is_anon_header(header):
                kind, name = "anon", ANON
            elif m := _CLASS_RE.search(header):
                kind, name = "class", m.group(1)
            elif (m := _METHOD_RE.search(header)) and m.group(1) not in _KEYWORDS and not re.search(
                    r"\bnew\s+$", header[:m.start()]):
                kind, name = "method", m.group(1)
                params = parse_params(m.group(0))
            else:
                kind, name = "block", ""
            stack.append((kind, name, i, hstart, params))
            last = i + 1
        elif c == "}":
            if stack:
                kind, name, start, hstart, params = stack.pop()
                scopes.append(Scope(kind, name, start, i, hstart, params))
            last = i + 1
        elif c == ";":
            last = i + 1
    scopes.extend(Scope(k, n, st, len(code), hs, ps) for k, n, st, hs, ps in stack)
    return _number_anonymous(sorted(scopes, key=lambda s: s.start))


def _number_anonymous(scopes: list[Scope]) -> list[Scope]:
    """Name anonymous classes ``$anon1``, ``$anon2``... per immediately enclosing class, like javac."""
    counters: dict[int, int] = {}
    out: list[Scope] = []
    for sc in scopes:
        if sc.kind == "anon":
            parents = [o for o in scopes
                       if o.kind in ("class", "anon") and o.start < sc.start and sc.end <= o.end]
            key = max(parents, key=lambda o: o.start).start if parents else -1
            counters[key] = counters.get(key, 0) + 1
            sc = Scope(sc.kind, f"{ANON}{counters[key]}", sc.start, sc.end, sc.header_start, sc.params)
        out.append(sc)
    return out


def is_anon(part: str) -> bool:
    return part.startswith(ANON)


def _line(src: str, offset: int) -> int:
    return src.count("\n", 0, offset) + 1


def locate(src: str, offset: int, scopes: list[Scope] | None = None) -> Location | None:
    """Package, enclosing class path and innermost method at ``offset``. None if outside any class."""
    scopes = scan_scopes(src) if scopes is None else scopes
    enclosing = sorted((s for s in scopes if s.start < offset <= s.end), key=lambda s: s.start)
    classes = [s for s in enclosing if s.kind in ("class", "anon")]
    if not classes or classes[0].kind != "class":
        return None
    methods = [s for s in enclosing if s.kind == "method"]
    method = None
    params: tuple[str, ...] | None = None
    path_end = len(enclosing)
    inner = classes[-1]
    if methods:
        inner = methods[-1]
        method, params = inner.name, inner.params
        path_end = enclosing.index(inner)
    class_path = tuple(s.name for s in enclosing[:path_end] if s.kind in ("class", "anon"))
    if method is not None and class_path and method == class_path[-1]:
        method = "<init>"
    pkg = _PACKAGE_RE.search(blank_comments_and_literals(src))
    return Location(pkg.group(1) if pkg else "", class_path, method, _line(src, offset), params,
                    (_line(src, inner.header_start), _line(src, inner.end)))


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
