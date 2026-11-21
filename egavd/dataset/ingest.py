"""Copy raw benchmark APKs into a content-addressed store and write ``data/apk_index.csv``.

Layout rules per benchmark (which folder means which source, family and variant) are recorded in
``docs/DECISIONS.md``. The family drives the split (no family in more than one split), so it groups
near-duplicates: all Ghera variants of one benchmark, numbered DroidBench/ICC-Bench siblings, all
InsecureBank builds.

Ingestion is deterministic: raw paths are walked in sorted order, duplicates resolve to the first path,
and the index is sorted by sha256. APKs are only hashed, copied and have their binary manifest parsed
(no execution). Run it inside the Docker image (``make ingest``).
"""

from __future__ import annotations

import csv
import hashlib
import io
import logging
import os
import re
import shutil
import tempfile
import zipfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

log = logging.getLogger(__name__)

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
MAX_MANIFEST_BYTES = 8 * 1024 * 1024  # refuse to inflate larger manifests (zip-bomb guard)
INDEX_COLUMNS = ("sha256", "source", "app_name", "version", "family", "has_source", "variant", "package",
                 "raw_path")
SKIP_ROOTS = frozenset({"standards"})

Source = Literal["ghera", "droidbench", "iccbench", "diva", "insecurebank", "mastg", "fdroid", "other"]
Variant = Literal["benign", "secure", "malicious", ""]


class ApkRecord(BaseModel):
    """One row of ``data/apk_index.csv``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    source: Source
    app_name: str = Field(min_length=1)
    version: str = ""
    family: str = Field(min_length=1)
    has_source: bool
    variant: Variant = ""
    package: str = ""
    raw_path: str = Field(min_length=1)


@dataclass(frozen=True)
class Classified:
    source: Source
    family: str
    variant: Variant
    has_source: bool


@dataclass(frozen=True)
class ManifestInfo:
    package: str
    version: str


# --- classification of raw paths --------------------------------------------------------------------


def _strip_digits(name: str) -> str:
    """``Merge1`` -> ``Merge``; keeps the name if it is all digits."""
    return re.sub(r"[_-]?\d+$", "", name) or name


def _has_src(d: Path) -> bool:
    return (d / "src").is_dir() or (d / "app" / "src").is_dir()


def _ghera(raw: Path, parts: tuple[str, ...]) -> Classified:
    # ghera/<Category>/<Benchmark>/<Variant>[/...]/x.apk, or ghera/<Category>/<Benchmark>/x.apk
    if len(parts) < 4:
        raise ValueError("expected ghera/<Category>/<Benchmark>/...")
    family = "/".join(parts[:3])
    if len(parts) == 4:
        # An APK directly in the benchmark folder is the third-party target app (Mms.apk in the "-Fat"
        # benchmark): it is the vulnerable app and ships without source.
        return Classified("ghera", family, "benign", False)
    role = parts[3].lower().split("-")[0]
    if role not in ("benign", "secure", "malicious"):
        raise ValueError(f"unknown Ghera variant folder {parts[3]!r}")
    variant: Variant = role  # type: ignore[assignment]
    return Classified("ghera", family, variant, _has_src(raw.joinpath(*parts[:4])))


def _droidbench(raw: Path, parts: tuple[str, ...]) -> Classified:
    # DroidBench/apk/<Category>[/<Set>]/<Name>.apk ; source in DroidBench/projects/<same path>
    if len(parts) < 4 or parts[1] != "apk":
        raise ValueError("expected DroidBench/apk/<Category>/...")
    stem = Path(parts[-1]).stem
    group = parts[3] if len(parts) > 4 else _strip_digits(stem)
    has_src = raw.joinpath(parts[0], "projects", *parts[2:-1], stem).is_dir()
    return Classified("droidbench", f"droidbench/{parts[2]}/{group}", "", has_src)


def _iccbench(raw: Path, parts: tuple[str, ...]) -> Classified:
    # ICC-Bench/apks/<Category>/<name>.apk ; source in ICC-Bench/<name>/
    if len(parts) < 4 or parts[1] != "apks":
        raise ValueError("expected ICC-Bench/apks/<Category>/...")
    stem = Path(parts[-1]).stem
    return Classified("iccbench", f"iccbench/{parts[2]}/{_strip_digits(stem)}", "",
                      raw.joinpath(parts[0], stem).is_dir())


def _insecurebank(raw: Path, parts: tuple[str, ...]) -> Classified:
    root = raw / parts[0]
    if "wip-attackercode" in parts:
        apk_dir = raw.joinpath(*parts[:-1])
        return Classified("insecurebank", "insecurebank", "malicious", _has_src(apk_dir))
    return Classified("insecurebank", "insecurebank", "benign", _has_src(root / "InsecureBankv2"))


def _vulstotal(raw: Path, parts: tuple[str, ...]) -> Classified:
    stem = Path(parts[-1]).stem
    if stem.lower().startswith("mstg"):
        return Classified("mastg", f"mastg/{stem}", "", False)
    return Classified("other", f"vulstotal/{stem}", "", False)


def _diva(raw: Path, parts: tuple[str, ...]) -> Classified:
    return Classified("diva", "diva", "benign", True)


_ROOTS = {
    "ghera": _ghera,
    "droidbench": _droidbench,
    "icc-bench": _iccbench,
    "insecurebankv2": _insecurebank,
    "vulstotal": _vulstotal,
    "diva-android": _diva,
}


def classify(raw_dir: Path, rel: Path) -> Classified | None:
    """Map an APK path relative to ``raw_dir`` to its source/family/variant. None = skip this root."""
    parts = rel.parts
    root = parts[0].lower()
    if root in SKIP_ROOTS:
        return None
    fn = _ROOTS.get(root)
    if fn is None:
        raise ValueError(f"no ingest rule for raw folder {parts[0]!r} (add one; record it in DECISIONS.md)")
    return fn(raw_dir, parts)


# --- hashing, manifest, copying ---------------------------------------------------------------------


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def info_from_manifest_xml(root: Any) -> ManifestInfo:
    """Extract package and version from a parsed (lxml) ``<manifest>`` element."""
    package = root.get("package") or ""
    version = root.get(f"{ANDROID_NS}versionName") or root.get(f"{ANDROID_NS}versionCode") or ""
    return ManifestInfo(str(package), str(version))


def read_manifest_info(apk: Path) -> ManifestInfo | None:
    """Parse ``AndroidManifest.xml`` (binary AXML) without executing anything. None if unreadable."""
    try:
        with zipfile.ZipFile(apk) as zf:
            entry = zf.getinfo("AndroidManifest.xml")
            if entry.file_size > MAX_MANIFEST_BYTES:
                log.warning("%s: manifest too large (%d bytes), skipped", apk, entry.file_size)
                return None
            data = zf.read(entry)
    except (KeyError, zipfile.BadZipFile, OSError) as exc:
        log.warning("%s: cannot read AndroidManifest.xml: %s", apk, exc)
        return None
    try:
        from loguru import logger as _loguru  # androguard 4 logs through loguru

        _loguru.disable("androguard")
        from androguard.core.axml import AXMLPrinter

        root = AXMLPrinter(data).get_xml_obj()
    except Exception as exc:  # androguard raises assorted errors on malformed input
        log.warning("%s: cannot parse AndroidManifest.xml: %s", apk, exc)
        return None
    if root is None:
        return None
    return info_from_manifest_xml(root)


def _copy_into_store(src: Path, sha: str, apks_dir: Path) -> None:
    dest = apks_dir / f"{sha}.apk"
    if dest.is_file():
        if sha256_file(dest) == sha:
            return
        log.warning("%s: content does not match its name, replacing", dest)
    apks_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=apks_dir, prefix=f".{sha}.", suffix=".tmp")
    os.close(fd)
    try:
        shutil.copyfile(src, tmp)
        if sha256_file(Path(tmp)) != sha:
            raise OSError(f"{src} changed while being copied")
        os.replace(tmp, dest)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def iter_raw_apks(raw_dir: Path) -> Iterator[Path]:
    """APK paths relative to ``raw_dir``, sorted by their POSIX form (stable across platforms)."""
    found = [p.relative_to(raw_dir) for p in raw_dir.rglob("*") if p.suffix.lower() == ".apk" and p.is_file()]
    yield from sorted(found, key=lambda p: p.as_posix())


# --- index I/O --------------------------------------------------------------------------------------


def write_index(path: Path, records: Iterable[ApkRecord]) -> None:
    rows = sorted(records, key=lambda r: r.sha256)
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=INDEX_COLUMNS, lineterminator="\n")
    w.writeheader()
    for r in rows:
        d = r.model_dump()
        d["has_source"] = "true" if r.has_source else "false"
        w.writerow(d)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(buf.getvalue())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def read_index(path: Path) -> list[ApkRecord]:
    with path.open(encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        if tuple(reader.fieldnames or ()) != INDEX_COLUMNS:
            raise ValueError(f"{path}: columns {reader.fieldnames} != {list(INDEX_COLUMNS)}")
        out = []
        for lineno, row in enumerate(reader, 2):
            if row["has_source"] not in ("true", "false"):
                raise ValueError(f"{path}:{lineno}: has_source must be true/false")
            out.append(ApkRecord.model_validate({**row, "has_source": row["has_source"] == "true"}))
    return out


# --- driver -----------------------------------------------------------------------------------------


@dataclass
class IngestResult:
    records: list[ApkRecord]
    duplicates: list[tuple[str, str]]  # (skipped raw path, raw path kept)
    skipped: list[str]


def ingest(raw_dir: Path, apks_dir: Path, *, copy: bool = True) -> IngestResult:
    """Hash, classify and (optionally) copy every APK under ``raw_dir``. Raises on unknown layouts."""
    raw_dir = raw_dir.resolve()
    if not raw_dir.is_dir():
        raise FileNotFoundError(f"raw dir not found: {raw_dir}")
    by_sha: dict[str, ApkRecord] = {}
    duplicates: list[tuple[str, str]] = []
    skipped: list[str] = []
    for rel in iter_raw_apks(raw_dir):
        cls = classify(raw_dir, rel)
        if cls is None:
            skipped.append(rel.as_posix())
            continue
        src = raw_dir / rel
        sha = sha256_file(src)
        if sha in by_sha:
            kept = by_sha[sha]
            duplicates.append((rel.as_posix(), kept.raw_path))
            level = logging.WARNING if kept.family != cls.family else logging.INFO
            log.log(level, "duplicate APK %s (same as %s, family %s vs %s)", rel.as_posix(), kept.raw_path,
                    cls.family, kept.family)
            continue
        info = read_manifest_info(src) or ManifestInfo("", "")
        by_sha[sha] = ApkRecord(sha256=sha, source=cls.source, app_name=src.stem, version=info.version,
                                family=cls.family, has_source=cls.has_source, variant=cls.variant,
                                package=info.package, raw_path=rel.as_posix())
        if copy:
            _copy_into_store(src, sha, apks_dir)
    records = sorted(by_sha.values(), key=lambda r: r.sha256)
    return IngestResult(records, duplicates, skipped)
