"""Standards retrieval (MASVS controls + CWE weaknesses) with TF-IDF (M5; docs/DECISIONS.md)."""

from __future__ import annotations

import json
import logging
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

import yaml
from lxml import etree

from egavd.store import REPO_ROOT

log = logging.getLogger(__name__)
CACHE = REPO_ROOT / ".cache" / "rag" / "corpus.json"
CWE_NS = "{*}"  # namespace-agnostic (CWE 4.x: cwe-7, 5.x: cwe-8)


@dataclass(frozen=True)
class Chunk:
    id: str  # e.g. CWE-89 or MASVS-CODE-4
    ref: str  # human-readable reference
    text: str


def standards_dir(configured: str | None = None) -> Path | None:
    cands = [configured, os.environ.get("EGAVD_STANDARDS_DIR")]
    raw = os.environ.get("EGAVD_RAW_DIR")
    if raw:
        cands.append(str(Path(raw) / "standards"))
    for c in cands:
        if c:
            p = Path(c)
            p = p if p.is_absolute() else REPO_ROOT / p
            if p.is_dir():
                return p
    return None


def _text(el: Any) -> str:
    return " ".join(" ".join(el.itertext()).split()) if el is not None else ""


def cwe_chunks(xml_file: Path) -> list[Chunk]:
    out = []
    for _event, el in etree.iterparse(
        str(xml_file), tag=f"{CWE_NS}Weakness", huge_tree=True, resolve_entities=False, no_network=True
    ):
        cid = f"CWE-{el.get('ID')}"
        desc = _text(el.find(f"{CWE_NS}Description"))
        ext = _text(el.find(f"{CWE_NS}Extended_Description"))[:600]
        out.append(Chunk(cid, f"{cid}: {el.get('Name')}", f"{el.get('Name')}. {desc} {ext}".strip()))
        el.clear()
    return out


def masvs_chunks(yaml_file: Path) -> list[Chunk]:
    data = yaml.safe_load(yaml_file.read_text(encoding="utf-8"))
    out = []
    for g in data.get("groups", []):
        for c in g.get("controls", []):
            text = f"{c.get('statement', '')} {' '.join(str(c.get('description', '')).split())}"
            out.append(Chunk(c["id"], f"{c['id']}: {c.get('statement', '')}", text.strip()))
    return out


def build_corpus(sdir: Path) -> list[Chunk]:
    chunks: list[Chunk] = []
    cwe = sdir / "cwec_v5.0.xml"
    if not cwe.is_file():
        cwe = next(iter(sorted(sdir.glob("cwec*.xml"))), cwe)
    if cwe.is_file():
        chunks += cwe_chunks(cwe)
    masvs = sdir / "masvs" / "OWASP_MASVS.yaml"
    if masvs.is_file():
        chunks += masvs_chunks(masvs)
    return sorted(chunks, key=lambda c: c.id)


def load_corpus(configured_dir: str | None = None, cache_file: Path = CACHE) -> list[Chunk]:
    if cache_file.is_file():
        return [Chunk(**d) for d in json.loads(cache_file.read_text(encoding="utf-8"))]
    sdir = standards_dir(configured_dir)
    if sdir is None:
        log.warning("no standards corpus found; slices will carry no standard evidence")
        return []
    chunks = build_corpus(sdir)
    cache_file.parent.mkdir(parents=True, exist_ok=True)
    cache_file.write_text(json.dumps([c.__dict__ for c in chunks], sort_keys=True), encoding="utf-8")
    return chunks


class Retriever:
    def __init__(self, chunks: Iterable[Chunk]):
        from sklearn.feature_extraction.text import TfidfVectorizer

        self.chunks = list(chunks)
        self.by_id = {c.id: c for c in self.chunks}
        self.masvs = [c for c in self.chunks if c.id.startswith("MASVS-")]
        self._vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True)
        self._mat = self._vec.fit_transform([f"{c.ref} {c.text}" for c in self.masvs]) if self.masvs else None

    def retrieve(
        self, cwes: Iterable[str], query: str, k: int, masvs_group: str | None = None
    ) -> list[Chunk]:
        """Exact chunks for ``cwes`` first, then the best MASVS controls for ``query`` (restricted to
        ``masvs_group`` when it has controls); ``k`` in total."""
        out = [self.by_id[c] for c in cwes if c in self.by_id][:k]
        if len(out) < k and self._mat is not None and query.strip():
            scores = (self._mat @ self._vec.transform([query]).T).toarray().ravel()
            pool = [i for i, c in enumerate(self.masvs) if masvs_group and c.id.startswith(masvs_group + "-")]
            pool = pool or list(range(len(self.masvs)))
            order = sorted(pool, key=lambda i: (-scores[i], self.masvs[i].id))
            for i in order:
                if len(out) >= k:
                    break
                out.append(self.masvs[i])
        return out


# class_id -> MASVS group (docs/EVALUATION.md class table)
CLASS_MASVS = {
    "exported_component": "MASVS-PLATFORM",
    "log_leak": "MASVS-STORAGE",
    "insecure_storage": "MASVS-STORAGE",
    "sqli": "MASVS-CODE",
    "weak_crypto": "MASVS-CRYPTO",
    "insecure_tls": "MASVS-NETWORK",
    "webview": "MASVS-PLATFORM",
    "hardcoded_secret": "MASVS-STORAGE",
    "intent_redirection": "MASVS-PLATFORM",
    "data_leak": "MASVS-PRIVACY",
    "cleartext_traffic": "MASVS-NETWORK",
}


@cache
def default_retriever(configured_dir: str | None = None) -> Retriever:
    return Retriever(load_corpus(configured_dir))


def query_for(class_id: str, cwe_refs: Iterable[str], sink_api: str | None, message: str | None) -> str:
    words = [class_id.replace("_", " ")]
    words += list(cwe_refs)
    if sink_api:
        words.append(re.sub(r"[<>:(),.]", " ", sink_api))
    if message:
        words.append(message)
    return " ".join(words)
